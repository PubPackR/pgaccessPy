import importlib
import json
import sys
import types
import warnings

import pytest
import sfsecrets

import pgaccess.credentials as credentials
from pgaccess.credentials import SECRET_NAME, CredentialManager

# A value that no error message in this module may ever echo.
SENTINEL = "canary-value-that-must-never-be-printed"

# sfsecrets' env backend reads the secret from SF_SECRET_ plus its name in upper
# case, "-" as "_".
SECRET_VARIABLE = "SF_SECRET_STUDYFLIX_POSTGRESQL_CONNECTION"


def _provide_db_connection(monkeypatch, password="secret"):
    """The connection secret as Secret Manager holds it, given through sfsecrets'
    env backend. Until sfsecrets 0.2.0 this suite wrote Fernet-encrypted files
    for the file backend instead, which is gone."""
    monkeypatch.setenv(SECRET_VARIABLE, json.dumps(
        {"host": "h", "port": "5432", "dbname": "d", "user": "u", "password": password}))


@pytest.fixture(autouse=True)
def _isolated_secrets_environment(monkeypatch):
    """Pin the ambient state sfsecrets reads, and clear its cache.

    SF_SECRET_BACKEND picks the backend: env here, so nothing reaches Secret
    Manager. GOOGLE_APPLICATION_CREDENTIALS pointing at an existing file makes
    sfsecrets.is_production() true, and a production host refuses every backend
    but gsm. On a developer machine authenticated for Secret Manager that would
    fail every test below with "this host is in production mode" instead of
    testing what the test is named after. DB_KEY_DIR is unset because setting it
    now warns.

    The cache is keyed by (backend, name, version) and lives for the process, so
    one test's secret would reach the next without the clear.
    """
    monkeypatch.setenv("SF_SECRET_BACKEND", "env")
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.delenv(SECRET_VARIABLE, raising=False)
    monkeypatch.delenv("DB_KEY_DIR", raising=False)
    sfsecrets.secret_cache_clear()
    yield
    sfsecrets.secret_cache_clear()


def test_local_mode_returns_local_config(monkeypatch):
    monkeypatch.setenv("DB_MODE", "local")
    monkeypatch.setenv("DB_LOCAL_HOST", "myhost")
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: "pw ")
    cfg = CredentialManager().get_db_config()
    assert cfg["type"] == "local" and cfg["host"] == "myhost" and cfg["password"] == "pw"


def test_invalid_mode_raises(monkeypatch):
    monkeypatch.setenv("DB_MODE", "banana")
    with pytest.raises(RuntimeError):
        CredentialManager().get_db_config()


def test_server_mode_without_the_secret_raises(monkeypatch):
    """The error comes from sfsecrets' backend, not from this module, and names
    what is missing: on the env backend, the unset SF_SECRET_ variable. It used
    to be the file backend's missing files, which sfsecrets 0.2.0 removed."""
    monkeypatch.setenv("DB_MODE", "server")
    with pytest.raises(KeyError, match=f"{SECRET_VARIABLE} is not set"):
        CredentialManager().get_db_config()


def test_default_ssl_root_cert_points_at_the_rds_bundle(monkeypatch):
    """Asserted as a literal so changing it has to be deliberate. The default
    used to be ../../keys/PostgreSQL_DB/eu-central-1-bundle.pem, which does not
    exist on shiny.studyflix.info -- every server-mode connect failed on it."""
    monkeypatch.setenv("DB_MODE", "server")
    monkeypatch.delenv("DB_SSL_ROOT_CERT", raising=False)
    _provide_db_connection(monkeypatch)
    cfg = CredentialManager().get_db_config()
    assert cfg["sslrootcert"] == "../../metabase-data/postgres/eu-central-1-bundle.pem"


def test_server_mode_resolves_through_sfsecrets_and_builds_config(monkeypatch):
    """End to end against the real sfsecrets, on its env backend: sfsecrets reads
    the secret, and this module shapes it into psycopg2's keywords."""
    monkeypatch.setenv("DB_MODE", "server")
    _provide_db_connection(monkeypatch)
    cfg = CredentialManager(ssl_root_cert="/c.pem").get_db_config()
    assert cfg["type"] == "server" and cfg["database"] == "d" and cfg["password"] == "secret"
    assert cfg["sslmode"] == "verify-full" and cfg["sslrootcert"] == "/c.pem"


def test_resolving_the_secret_raises_no_warning(monkeypatch):
    """sfsecrets 0.2.0 warns when it is handed key_dir, which belonged to its
    removed file backend, and its next release refuses it with a TypeError. So
    nothing reaching sfsecrets may make it warn: an error here means an argument
    it is about to refuse is still passed on."""
    monkeypatch.setenv("DB_MODE", "server")
    _provide_db_connection(monkeypatch)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        CredentialManager(ssl_root_cert="/c.pem").get_db_config()


def _fake_secret_get(payload, seen=None):
    def secret_get(name, **kwargs):
        if seen is not None:
            seen["name"] = name
            seen.update(kwargs)
        return payload
    return secret_get


def test_only_the_secret_name_reaches_sfsecrets(monkeypatch):
    """key_dir is accepted for now but not passed on, even when a caller gives
    one: sfsecrets' next release refuses it."""
    seen = {}
    monkeypatch.setenv("DB_MODE", "server")
    monkeypatch.setattr(sfsecrets, "secret_get", _fake_secret_get(json.dumps(
        {"host": "h", "port": "5432", "dbname": "d", "user": "u", "password": "p"}), seen))
    with pytest.warns(DeprecationWarning):
        CredentialManager(key_dir="/srv/keys/PostgreSQL_DB").get_db_config()
    assert seen == {"name": SECRET_NAME}


def test_key_dir_is_accepted_with_a_deprecation_warning(monkeypatch):
    """A caller that still passes key_dir keeps working, and is told to drop it.
    admanager-control's tests construct CredentialManager(key_dir=...)."""
    monkeypatch.setenv("DB_MODE", "server")
    _provide_db_connection(monkeypatch)
    with pytest.warns(DeprecationWarning, match="key_dir and DB_KEY_DIR"):
        cfg = CredentialManager(key_dir="PostgreSQL_DB", ssl_root_cert="/c.pem").get_db_config()
    assert cfg["password"] == "secret"


def test_db_key_dir_is_accepted_with_a_deprecation_warning(monkeypatch):
    """DB_KEY_DIR, the variable an operator could set by hand, warns the same
    way and is ignored."""
    monkeypatch.setenv("DB_MODE", "server")
    monkeypatch.setenv("DB_KEY_DIR", "../../keys/PostgreSQL_DB")
    _provide_db_connection(monkeypatch)
    with pytest.warns(DeprecationWarning, match="key_dir and DB_KEY_DIR"):
        cfg = CredentialManager(ssl_root_cert="/c.pem").get_db_config()
    assert cfg["password"] == "secret"


def test_a_secret_that_is_not_json_is_refused_without_echoing_it(monkeypatch):
    """json.JSONDecodeError.doc holds the whole string that failed to parse --
    for this secret, the connection details and the password. The refusal must
    name neither, and must not leave the JSONDecodeError reachable through the
    exception chain, where a logger walking __context__ would find .doc."""
    monkeypatch.setenv("DB_MODE", "server")
    monkeypatch.setattr(sfsecrets, "secret_get", _fake_secret_get("not json: " + SENTINEL))
    with pytest.raises(RuntimeError) as excinfo:
        CredentialManager().get_db_config()
    assert SENTINEL not in str(excinfo.value)
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_a_secret_that_is_not_an_object_is_refused(monkeypatch):
    """A bare JSON scalar parses fine and would then fail deep inside the
    shaping with a TypeError about subscripting an int."""
    monkeypatch.setenv("DB_MODE", "server")
    monkeypatch.setattr(sfsecrets, "secret_get", _fake_secret_get("123"))
    with pytest.raises(RuntimeError, match="not to the JSON object"):
        CredentialManager().get_db_config()


def test_a_secret_missing_a_field_names_the_field_and_no_value(monkeypatch):
    monkeypatch.setenv("DB_MODE", "server")
    monkeypatch.setattr(sfsecrets, "secret_get", _fake_secret_get(json.dumps(
        {"host": SENTINEL, "port": "5432", "dbname": "d", "user": "u"})))
    with pytest.raises(RuntimeError) as excinfo:
        CredentialManager().get_db_config()
    assert "password" in str(excinfo.value)
    assert SENTINEL not in str(excinfo.value)


def test_a_missing_sfsecrets_names_the_vendoring_contract(monkeypatch):
    """sfsecrets is not a dependency of this package: the consuming app vendors
    it as a git submodule and puts it on sys.path (base-64's func/_bootstrap.py).
    That contract is implicit, so this pins the error an app gets when it forgets
    -- a bare "No module named 'sfsecrets'" would leave whoever hits it guessing.

    Setting sys.modules["sfsecrets"] = None is what makes `import sfsecrets`
    fail; the reload at the end puts the module the other tests use back.
    """
    monkeypatch.setitem(sys.modules, "sfsecrets", None)
    try:
        with pytest.raises(ImportError) as excinfo:
            importlib.reload(credentials)
        message = str(excinfo.value)
        assert "sfsecrets" in message and "vendor" in message
    finally:
        monkeypatch.undo()
        importlib.reload(credentials)


class _SfsecretsImportFails:
    """A finder that makes `import sfsecrets` fail the way a dependency missing
    INSIDE sfsecrets fails: ModuleNotFoundError naming that other module."""

    def find_spec(self, fullname, path=None, target=None):
        if fullname == "sfsecrets":
            raise ModuleNotFoundError("No module named 'google'", name="google")
        return None


def test_an_import_error_from_inside_sfsecrets_is_not_blamed_on_the_submodule(monkeypatch):
    """"sfsecrets is missing" and "something sfsecrets needs is missing" are
    different faults with different fixes. Reporting the second as the first
    sends whoever hits it to the wrong file.
    """
    for name in [n for n in sys.modules if n == "sfsecrets" or n.startswith("sfsecrets.")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setattr(sys, "meta_path", [_SfsecretsImportFails()] + sys.meta_path)
    try:
        with pytest.raises(ModuleNotFoundError) as excinfo:
            importlib.reload(credentials)
        assert excinfo.value.name == "google"
        assert "vendor" not in str(excinfo.value)
    finally:
        monkeypatch.undo()
        importlib.reload(credentials)


def test_an_sfsecrets_without_secret_get_is_refused_with_the_submodule_remedy(monkeypatch):
    """An empty directory on sys.path imports as an implicit namespace package,
    so `import sfsecrets` succeeds and nothing fails until a resolution calls
    secret_get -- an AttributeError naming neither submodules nor vendoring.
    Measured: an empty func/sfsecrets/ with func/ on sys.path imports as
    <module 'sfsecrets' (namespace)> with no secret_get.

    No consumer's bootstrap produces that today: base-64 puts func/pgaccessPy on
    sys.path and base-65 puts func/sfsecrets, and an uninitialised submodule
    raises ModuleNotFoundError there (measured too). So this guards a wiring
    mistake rather than the layout in use.
    """
    monkeypatch.setitem(sys.modules, "sfsecrets", types.ModuleType("sfsecrets"))
    try:
        with pytest.raises(ImportError) as excinfo:
            importlib.reload(credentials)
        assert "secret_get" in str(excinfo.value)
        assert "git submodule update" in str(excinfo.value)
    finally:
        monkeypatch.undo()
        importlib.reload(credentials)
