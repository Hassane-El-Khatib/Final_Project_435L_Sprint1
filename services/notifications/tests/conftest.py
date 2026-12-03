"""Fixtures for the Notification and Alert Management Service tests."""

import pytest

from common.config import SERVICE_KEY
from testsupport import stub_clients

SERVICE_HEADERS = {"X-Service-Key": SERVICE_KEY}


@pytest.fixture
def notifications_module(test_db, audit, monkeypatch):
    """The notifications service module wired to the test database."""
    from services.notifications import app as module

    stub_clients(monkeypatch, module, audit)
    module.app.config["FAULT_INJECTION"] = False
    return module


@pytest.fixture
def client(notifications_module):
    """A Flask test client for the notifications service."""
    return notifications_module.app.test_client()


@pytest.fixture
def notify(client):
    """Create a notification the way other services do (X-Service-Key)."""

    def create(user_id=2, severity="High", notification_type="Security Alert", title="Test alert"):
        body = {"user_id": user_id, "title": title, "message": "Something needs attention",
                "notification_type": notification_type, "severity": severity}
        response = client.post("/notifications", json=body, headers=SERVICE_HEADERS)
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]

    return create
