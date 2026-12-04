"""Fixtures for the Security Reports Service tests."""

import pytest

from testsupport import stub_clients


@pytest.fixture
def reports_module(test_db, audit, monkeypatch):
    """The reports service module wired to the test database."""
    from services.reports import app as module

    stub_clients(monkeypatch, module, audit)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(reports_module):
    """A Flask test client for the reports service."""
    return reports_module.app.test_client()


@pytest.fixture
def add_logs(test_db):
    """Insert audit records directly so the activity report has data."""
    from common.db import Database

    def insert(*actions):
        with Database.session() as connection:
            connection.executemany("INSERT INTO logs (user_id, action, description, severity, related_service) "
                                   "VALUES (1, ?, 'test', 'Information', 'users')", [(a,) for a in actions])

    return insert
