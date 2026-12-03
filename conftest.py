"""Shared pytest fixtures for every service test suite.

Tests never touch database/sidrms.db: each test gets a private copy of a freshly built
database in a temporary folder, and calls to other services are replaced by recorders.
"""

import shutil

import pytest

from common.auth import create_token
from common.db import Database
from testsupport import ACCOUNTS, CallRecorder


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    """Build the seeded database once per test session (bcrypt hashing is slow)."""
    from database.init_db import build_database

    path = tmp_path_factory.mktemp("template") / "template.db"
    build_database(str(path), verbose=False)
    return path


@pytest.fixture
def test_db(template_db, tmp_path, monkeypatch):
    """Give the test its own copy of the seeded database."""
    path = tmp_path / "test.db"
    shutil.copy(template_db, path)
    monkeypatch.setattr(Database, "path", str(path))
    monkeypatch.setattr(Database, "timeout", 0.2)
    return path


@pytest.fixture
def audit(monkeypatch):
    """Replace audit logging everywhere it is imported in the common package."""
    recorder = CallRecorder()
    monkeypatch.setattr("common.clients.log_event", recorder)
    monkeypatch.setattr("common.auth.log_event", recorder)
    return recorder


@pytest.fixture
def tokens():
    """Valid JWTs for each seeded role."""
    return {key: create_token(uid, name, role) for key, (uid, name, role) in ACCOUNTS.items()}


@pytest.fixture
def auth(tokens):
    """Return Authorization headers for a role key such as "admin" or "analyst"."""

    def headers(role):
        return {"Authorization": f"Bearer {tokens[role]}"}

    return headers


@pytest.fixture
def fresh_limits():
    """Start every test with empty rate-limit counters (when the rate-limit module exists)."""
    try:
        from common.rate_limit import reset_all
    except ImportError:
        yield
        return
    reset_all()
    yield
    reset_all()


@pytest.fixture
def database_offline(test_db):
    """Rename the test database for the duration of a test to simulate an outage."""
    offline = test_db.with_name("offline.db")

    def take_offline():
        test_db.rename(offline)

    yield take_offline
    if offline.exists():
        offline.rename(test_db)


@pytest.fixture(autouse=True)
def empty_cache():
    """Give every test an empty in-memory response cache (when the cache module exists)."""
    try:
        from common.cache import LocalBackend, cache
    except ImportError:
        yield
        return
    cache.backend = LocalBackend()
    cache.enabled = True
    cache.stats = {"hits": 0, "misses": 0, "bypasses": 0, "invalidations": 0}
    yield
