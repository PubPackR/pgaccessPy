"""Lints the package's Python code with the ruff rules of studyflix-apps "Lint folders" and
compares the counts per rule with tools/lint_exceptions.txt. The lint job of
.github/workflows/ci.yml runs it on every pull request.

Usage, from the package root:
  python3 tools/lint_package.py            check: exit 1 when a count differs from its line
  python3 tools/lint_package.py --update   lower the lines to the counts, remove those at 0
  python3 tools/lint_package.py --record   write the counts as they are, raising lines too

Which files: the Python files git tracks, outside tests/ and tools/, so the package's own
code. studyflix-apps counted the packages' Python hits the same way.

The rules are those studyflix-apps tools/lint_rules.md sets for the packages' Python: ruff
with tools/ruff.toml, and S1 (a suppression comment that names no rule). tools/ruff.toml and
tools/lint-requirements.txt are studyflix-apps tools/ruff.toml and
tools/lint-requirements.txt as of commit f9fa73863b1661c76a46a9f94d175dbe3ed8d679,
unchanged; their comments speak of studyflix-apps. A rule changes there first and is copied
here.

tools/lint_exceptions.txt holds one line per rule, "<rule> <count>": the violations the code
had when the check started. A count above its line, or a rule with hits and no line, fails:
a new violation. Fix it, or mark a reviewed exception on its line with "# noqa: <code>". A
count below its line fails too, until the line is lowered with --update, so the list only
shrinks.

A rule whose count rose points at its hits as GitHub annotations: every hit when the rule
has no line, since all of them are new; otherwise, with LINT_CHANGED_FROM set to a commit,
its hits on the lines changed since that commit. Without it, or when none of its hits is on
a changed line, it lists every hit of the rule.

Needs ruff 0.17.6 (tools/lint-requirements.txt); RUFF overrides where it is found. Another
ruff counts differently, so a local --record with it would write wrong lines. Python's
standard library only.
"""

import argparse
import collections
import json
import os
import pathlib
import re
import subprocess
import sys

RUFF_VERSION = "0.17.6"
RUFF_CONFIG = "tools/ruff.toml"
EXCEPTIONS_FILE = "tools/lint_exceptions.txt"
# Folders whose Python files are not the package's code.
NOT_LINTED = ("tests/", "tools/")

# studyflix-apps tools/check_lint.py, BLANKET_PY: a noqa comment that names no code, and so
# silences every rule on its line. ruff reads "noqa" in any case. One with a code after a
# colon, such as E402, is fine.
BLANKET_PY = re.compile(r"#.*\b(?i:noqa)\b(?!\s*:\s*[A-Z]+[0-9]+)")
BLANKET_RULE = "blanket_suppression"
BLANKET_MESSAGE = "a suppression that names no rule silences every rule on its line (S1)"

RULE_LINE = re.compile(r"^[A-Za-z0-9_.-]+ [1-9][0-9]*$")
# A hunk header of git diff -U0: the new side starts at line c and has d lines, 1 without ",d".
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

Hit = collections.namedtuple("Hit", "path line rule message")


def git(*args):
    """Runs git in the current directory and returns its stdout. Decoded with
    errors="replace": a file's content or name need not be UTF-8."""
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True, encoding="utf-8",
        errors="replace",
    ).stdout


def python_files():
    """The Python files git tracks, outside NOT_LINTED, sorted."""
    files = git("ls-files", "-z").split("\0")
    return sorted(f for f in files if f.endswith(".py") and not f.startswith(NOT_LINTED))


def suppression_hits(files):
    """S1: the lines with a "# noqa" that names no code."""
    hits = []
    for path in files:
        text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            if BLANKET_PY.search(line):
                hits.append(Hit(path, number, BLANKET_RULE, BLANKET_MESSAGE))
    return hits


def ruff_hits(files):
    """The ruff hits of the files, with tools/ruff.toml."""
    if not files:
        return []
    ruff = os.environ.get("RUFF", "ruff")
    version = subprocess.run(
        [ruff, "--version"], capture_output=True, text=True, check=True
    ).stdout.split()
    if version[-1:] != [RUFF_VERSION]:
        raise SystemExit(f"ruff {RUFF_VERSION} is needed, found: {' '.join(version)}")
    result = subprocess.run(
        [ruff, "check", "--config", RUFF_CONFIG, "--no-cache", "--output-format", "json", *files],
        check=False, capture_output=True, text=True, encoding="utf-8",
    )
    # 0: no hits, 1: hits; anything else is ruff failing.
    if result.returncode not in (0, 1):
        sys.stderr.write(result.stderr)
        raise SystemExit(f"ruff failed with exit code {result.returncode}")
    root = pathlib.Path.cwd().resolve()
    hits = []
    for item in json.loads(result.stdout or "[]"):
        path = pathlib.Path(item["filename"]).resolve().relative_to(root).as_posix()
        rule = item["code"] or "syntax-error"
        hits.append(Hit(path, item["location"]["row"], rule, item["message"]))
    return hits


def read_exceptions(path):
    """The exceptions file: its comment lines at the top, and {rule: count}. Stops on a
    malformed line or a rule listed twice."""
    file = pathlib.Path(path)
    lines = file.read_text(encoding="utf-8").splitlines() if file.exists() else []
    header, counts = [], {}
    for line in lines:
        if not counts and (line.startswith("#") or not line.strip()):
            header.append(line)
            continue
        if not line.strip() or line.startswith("#"):
            continue
        if not RULE_LINE.match(line):
            raise SystemExit(f'{path}: malformed line, expected "<rule> <count>": {line}')
        rule, count = line.split()
        if rule in counts:
            raise SystemExit(f"{path}: rule listed twice: {rule}")
        counts[rule] = int(count)
    return header, counts


def write_exceptions(path, header, counts):
    """Writes the exceptions file, its header kept, one line per rule with a count above 0.
    LF line endings on every platform."""
    body = [f"{rule} {count}" for rule, count in sorted(counts.items()) if count > 0]
    pathlib.Path(path).write_text("\n".join(header + body) + "\n", encoding="utf-8", newline="\n")


def changed_lines(base, files):
    """The lines changed in the given files since a commit, as {path: set of the new file's
    line numbers}. A deleted file gets none, and so does a path git quotes."""
    if not files:
        return {}
    # As studyflix-apps tools/check_lint.py diffs: only the linted files, and options that
    # keep a local git config from changing the output (prefixes, colour, external diff
    # tools). git() decodes with errors="replace", since only the headers are read.
    diff = git(
        "-c", "core.quotePath=false", "diff", "-U0", "--no-color", "--no-ext-diff",
        "--no-textconv", "--find-renames", "--src-prefix=a/", "--dst-prefix=b/",
        f"{base}...HEAD", "--", *files,
    )
    changed = collections.defaultdict(set)
    path, in_header = None, False
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            path, in_header = None, True
        elif in_header and line.startswith("+++ "):
            # Only in a file's header: an added line can read "+++ b/..." too.
            name = line[len("+++ "):]
            path = name[len("b/"):] if name.startswith("b/") else None
        elif line.startswith("@@"):
            in_header = False
            match = HUNK.match(line)
            if path and match:
                start, size = int(match.group(1)), int(match.group(2) or 1)
                changed[path].update(range(start, start + size))
    return changed


def select_hits(rule_hits, allowed, changed):
    """As studyflix-apps tools/check_lint.py selects them, the hits to point at, of one rule
    whose count rose: every hit when the rule has no line (allowed 0), since every hit is
    new; otherwise those on changed lines. Empty when none lies on a changed line, or
    changed is None."""
    if allowed == 0:
        return list(rule_hits)
    if changed is None:
        return []
    return [h for h in rule_hits if h.line in changed.get(h.path, ())]


def report_rule(rule_hits, allowed, changed):
    """Prints the hits of one rule whose count rose: those select_hits picks as GitHub
    annotations, or every hit of the rule as a list when it picks none."""
    shown = select_hits(rule_hits, allowed, changed)
    if shown:
        for hit in shown:
            # GitHub's annotation syntax: %, CR and LF escaped as it requires.
            message = hit.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::error file={hit.path},line={hit.line}::{hit.rule}: {message}")
    else:
        for hit in rule_hits:
            print(f"  {hit.path}:{hit.line}: {' '.join(hit.message.split())}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--update", action="store_true", help="lower the lines to the counts")
    mode.add_argument("--record", action="store_true", help="write the counts as they are")
    args = parser.parse_args()
    # A message can hold any character, and a Windows console's code page cannot print them all.
    sys.stdout.reconfigure(errors="backslashreplace")

    files = python_files()
    hits = suppression_hits(files) + ruff_hits(files)
    counts = collections.Counter(hit.rule for hit in hits)
    header, listed = read_exceptions(EXCEPTIONS_FILE)

    if args.record:
        write_exceptions(EXCEPTIONS_FILE, header, counts)
        print(f"Recorded {len(hits)} hits of {len(counts)} rules in {EXCEPTIONS_FILE}")
        return 0
    if args.update:
        write_exceptions(
            EXCEPTIONS_FILE, header, {rule: min(n, counts[rule]) for rule, n in listed.items()}
        )
        print(f"Lowered the lines of {EXCEPTIONS_FILE} to the counts; none was raised")
        return 0

    rules = sorted(set(counts) | set(listed))
    rose = [rule for rule in rules if counts[rule] > listed.get(rule, 0)]
    fell = [rule for rule in rules if counts[rule] < listed.get(rule, 0)]
    base = os.environ.get("LINT_CHANGED_FROM", "")
    changed = changed_lines(base, files) if base and rose else None

    for rule in rose:
        if rule == BLANKET_RULE:
            way_out = 'name the rule it silences: "# noqa: <code>"'
        else:
            way_out = f'fix it, or mark a reviewed exception on its line with "# noqa: {rule}"'
        print(f"{rule}: {counts[rule]} hits, {EXCEPTIONS_FILE} allows {listed.get(rule, 0)}. "
              f"A new violation: {way_out}")
        report_rule([hit for hit in hits if hit.rule == rule], listed.get(rule, 0), changed)
    for rule in fell:
        print(f"{rule}: {counts[rule]} hits, {EXCEPTIONS_FILE} allows {listed[rule]}. "
              "Lower the line: python3 tools/lint_package.py --update")

    if rose or fell:
        print("\nThe counts now, in the file's format:")
        for rule, count in sorted(counts.items()):
            print(f"{rule} {count}")
        return 1

    print(f"Lint: {len(hits)} hits in {len(files)} files outside tests/ and tools/, "
          f"each rule within its line in {EXCEPTIONS_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
