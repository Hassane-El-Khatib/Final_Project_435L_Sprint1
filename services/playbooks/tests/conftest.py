"""Fixtures for the Security Playbook and Response Automation Service tests."""

import pytest

from testsupport import db_user_lookup, stub_clients


@pytest.fixture
def playbooks_module(test_db, audit, monkeypatch):
    """The playbooks service module wired to the test database; user lookups read the test database."""
    from services.playbooks import app as module

    module.stubs = stub_clients(monkeypatch, module, audit)
    monkeypatch.setattr(module, "get_user", db_user_lookup)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(playbooks_module):
    """A Flask test client for the playbooks service."""
    return playbooks_module.app.test_client()
