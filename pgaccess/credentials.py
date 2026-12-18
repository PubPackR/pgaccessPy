"""Generic Postgres credential resolver for the pgaccess Python DB layer.

Ported from the crawler repos' CredentialManager with the house fixes:
- explicit DB_MODE (server|local), not sys.stdout.isatty() guessing (that guess
  is what breaks under subprocess);
- SSL cert resolved from config/env, not __file__, defaulting to the base-app
  CWD-relative ../../metabase-data/... path (see README "Path defaults").

No AdManager references, no pandas: library-clean.

Resolving the server-mode credential now belongs to sfsecrets. This module asks
for it by NAME and never learns which backend answered -- Google Secret Manager
in production, an SF_SECRET_ environment variable (sfsecrets' env backend) in
tests. What stays here is the DB shaping: a secrets package has no business
knowing what sslmode is.

sfsecrets is deliberately NOT a dependency of this package. Consuming apps
vendor it as a git submodule and put it on sys.path before importing pgaccess
(base-64: func/sfsecrets plus func/_bootstrap.py), because the FlowForce host
runs no dependency-installation step -- the deploy only rsyncs files. That makes
the requirement implicit, so the import below states it when it fails and
tests/test_credentials.py pins that message.
"""
import getpass
import json
import os
import warnings

try:
    import sfsecrets
except ImportError as exc:
    if exc.name != "sfsecrets":
        # Something sfsecrets itself imports is missing. Re-raise it as itself:
        # an error must not send an operator to the wrong file.
        raise
    raise ImportError(
        "pgaccess.credentials resolves credentials through sfsecrets, which is "
        "not a dependency of this package: the consuming app vendors it as a git "
        "submodule and puts it on sys.path first (base-64's func/_bootstrap.py "
        "is the pattern). The import error that got us here is chained below."
    ) from exc

if not hasattr(sfsecrets, "secret_get"):
    # A directory on sys.path named sfsecrets but holding no module imports as an
    # implicit namespace package: the import above SUCCEEDS and the first
    # resolution dies on AttributeError instead. That is what an uninitialised
    # submodule looks like to any consumer that puts the containing directory on
    # sys.path rather than the submodule itself. No consumer does that today
    # (base-64 adds func/pgaccessPy, base-65 adds func/sfsecrets, and an empty
    # submodule then fails cleanly above), so this is a guard against a wiring
    # mistake, not against today's layout.
    raise ImportError(
        "sfsecrets imported but has no secret_get(): "
        f"{getattr(sfsecrets, '__file__', None)!r}. An empty directory on "
        "sys.path imports as a namespace package, which is what an "
        "uninitialised submodule looks like -- run `git submodule update --init "
        "--recursive` in the consuming app.")

SECRET_NAME = "studyflix-postgresql-connection"
# Field names, never values, appear in this module's error messages.
REQUIRED_FIELDS = ("host", "port", "dbname", "user", "password")

# On shiny.studyflix.info the RDS CA bundle sits in metabase-data/postgres/,
# which is where Billomatics::postgres_connect() points the R stack. Verified on
# the host 2026-08-04, after the previous keys/PostgreSQL_DB/ default failed to
# resolve.
DEFAULT_SSL_ROOT_CERT = "../../metabase-data/postgres/eu-central-1-bundle.pem"

_UNSET = object()  # marks "no value produced" without attaching implicit
                   # exception context -- see _resolve_secret.


class CredentialManager:
    def __init__(self, key_dir=None, ssl_root_cert=None, mode=None):
        """`key_dir`, and the DB_KEY_DIR variable, belonged to sfsecrets' file
        backend, which sfsecrets 0.2.0 removed. Both are still accepted, so a
        caller that passes them keeps working, but they are ignored, with a
        DeprecationWarning. They go in a later release.
        """
        if key_dir is not None or os.getenv("DB_KEY_DIR"):
            warnings.warn(
                "pgaccess CredentialManager: key_dir and DB_KEY_DIR belonged to "
                "sfsecrets' file backend, which sfsecrets 0.2.0 removed. They "
                "are ignored; drop them, they go in a later release.",
                DeprecationWarning, stacklevel=2)
        self.ssl_root_cert = ssl_root_cert or os.getenv("DB_SSL_ROOT_CERT", DEFAULT_SSL_ROOT_CERT)
        self.mode = (mode or os.getenv("DB_MODE", "server")).lower()

    def _resolve_secret(self):
        """The secret as a dict, or a RuntimeError that names no value.

        Only the name goes to sfsecrets. It picks the backend and raises its own
        error when the secret is missing (KeyError on the env backend). key_dir
        is not passed on: sfsecrets 0.2.0 ignores it with a DeprecationWarning,
        and its next release refuses it, which would make every connection a
        TypeError.
        """
        raw = sfsecrets.secret_get(SECRET_NAME)

        fields = _UNSET
        parse_error = None
        try:
            fields = json.loads(raw)
        except ValueError as exc:
            # json.JSONDecodeError sets .doc to the string it failed to parse --
            # here the WHOLE secret, password included. str(exc) is the
            # "Expecting value: line 1 column 1" form and carries none of it, so
            # it is safe to keep; it is captured here because the raise happens
            # below, OUTSIDE this block. `from None` would not be enough: it
            # clears __cause__ and sets __suppress_context__, but Python still
            # attaches __context__ to any raise executed lexically inside an
            # except block, so a logger walking __context__ directly
            # (Sentry-style capture, structured JSON logging) would reach .doc.
            parse_error = str(exc)
        if fields is _UNSET:
            raise RuntimeError(
                f"{SECRET_NAME} did not parse as JSON ({parse_error}). Its value is "
                "withheld from this message on purpose.")
        if not isinstance(fields, dict):
            # RuntimeError, not the TypeError that ruff's TRY004 asks for: the secret's
            # content is wrong, not the type of an argument, and every other way the
            # secret can be wrong raises RuntimeError too. A caller that reports these
            # messages tells them apart by type: admanager-ingestion's
            # do/main_check_credentials.py prints the message of an ImportError or a
            # RuntimeError, but only the type of anything else.
            raise RuntimeError(  # noqa: TRY004 -- a wrong secret, see the comment above
                f"{SECRET_NAME} decoded to {type(fields).__name__}, not to the JSON "
                "object this expects.")
        missing = [f for f in REQUIRED_FIELDS if f not in fields]
        if missing:
            raise RuntimeError(
                f"{SECRET_NAME} is missing the field(s): {', '.join(missing)}.")
        return fields

    def get_db_config(self):
        if self.mode == "local":
            return {"type": "local", "host": os.getenv("DB_LOCAL_HOST", "localhost"),
                    "port": "5432", "database": "studyflix_local", "user": "postgres",
                    "password": getpass.getpass("local DB password: ").strip()}
        if self.mode != "server":
            raise RuntimeError(f"DB_MODE must be 'server' or 'local', got {self.mode!r}")
        fields = self._resolve_secret()
        return {"type": "server", "host": fields["host"], "port": fields["port"],
                "database": fields["dbname"], "user": fields["user"],
                "password": fields["password"], "sslmode": "verify-full",
                "sslrootcert": self.ssl_root_cert}
