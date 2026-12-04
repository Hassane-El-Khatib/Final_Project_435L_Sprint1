"""Tests for the health and readiness endpoints, run on the users service.

Professional enhancement: Health and Readiness Checks.
Developed by: Hassane El Khatib
"""

from common import health


class TestHealth:
    """Liveness and readiness of the users service."""

    def test_health_is_public(self, client):
        body = client.get("/health").get_json()
        assert body["status"] == "UP" and body["service"] == "users"

    def test_ready_when_database_up_but_optional_services_down(self, client, monkeypatch):
        monkeypatch.setattr(health, "probe_service", lambda name: {"status": "DOWN", "latency_ms": 1.0})
        response = client.get("/ready")
        assert response.status_code == 200
        assert response.get_json()["status"] == "DEGRADED"

    def test_not_ready_when_database_down(self, client, database_offline, monkeypatch):
        monkeypatch.setattr(health, "probe_service", lambda name: {"status": "UP", "latency_ms": 1.0})
        database_offline()
        response = client.get("/ready")
        assert response.status_code == 503
        assert response.get_json()["checks"]["database"]["status"] == "DOWN"
