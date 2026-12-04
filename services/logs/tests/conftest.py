"""Fixtures for the Security Audit Logging Service tests."""

import pytest

from common.config import SERVICE_KEY
from testsupport import stub_clients

SERVICE_HEADERS = {"X-Service-Key": SERVICE_KEY}


@pytest.fixture
def logs_module(test_db, audit, monkeypatch, fresh_limits):
    """The logs service module wired to the test database."""
    from services.logs import app as module

    stub_clients(monkeypatch, module, audit)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(logs_module):
    """A Flask test client for the logs service."""
    return logs_module.app.test_client()


@pytest.fixture
def make_log(client):
    """Create a log record through the API the way other services do."""

    def create(action="LOGIN_SUCCESS", user_id=1, severity="Information", service="users", description=None):
        body = {"user_id": user_id, "action": action, "severity": severity, "related_service": service,
                "description": description or f"{action} test record"}
        response = client.post("/logs", json=body, headers=SERVICE_HEADERS)
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]

    return create
