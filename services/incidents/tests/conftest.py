"""Fixtures for the Incident Management Service tests."""

import pytest

from testsupport import db_user_lookup, stub_clients


@pytest.fixture
def incidents_module(test_db, audit, monkeypatch):
    """The incidents service module wired to the test database; user lookups read the test database."""
    from services.incidents import app as module

    module.stubs = stub_clients(monkeypatch, module, audit)
    monkeypatch.setattr(module, "get_user", db_user_lookup)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(incidents_module):
    """A Flask test client for the incidents service."""
    return incidents_module.app.test_client()


@pytest.fixture
def incident_body():
    """A valid incident report."""
    return {"title": "Ransom note on file server", "description": "Files renamed with .locked extension.",
            "category": "Malware", "severity": "High", "asset_id": 3}