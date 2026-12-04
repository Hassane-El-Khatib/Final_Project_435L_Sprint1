"""Fixtures for the Users and Identity Management Service tests."""

import pytest

from testsupport import stub_clients


@pytest.fixture
def users_module(test_db, audit, monkeypatch, fresh_limits):
    """The users service module wired to the test database, with other services stubbed."""
    from services.users import app as module

    module.stubs = stub_clients(monkeypatch, module, audit)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(users_module):
    """A Flask test client for the users service."""
    return users_module.app.test_client()


@pytest.fixture
def new_user():
    """A valid registration body for a Regular User."""
    return {
        "full_name": "Test Person",
        "username": "test_person",
        "email": "test.person@sidrms.com",
        "password": "Strong@Pass1",
        "department": "Engineering",
        "role": "Regular User",
    }
