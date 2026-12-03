"""HTTP status codes and readiness for the notifications service.

Developed by: Hassane El Khatib
"""

from common import health


def test_400_unknown_query_parameter(client, auth):
    assert client.get("/notifications/user/4?sort=asc", headers=auth("admin")).status_code == 400


def test_401_without_token(client):
    assert client.get("/notifications/1").get_json()["code"] == 401


def test_403_other_users_notification(client, auth):
    assert client.put("/notifications/1/read", headers=auth("analyst")).status_code == 403


def test_404_unknown_notification(client, auth):
    assert client.get("/notifications/5000", headers=auth("admin")).status_code == 404


def test_500_without_leaking_details(client, auth, notifications_module):
    notifications_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/notifications/1", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 500 and "Traceback" not in response.get_data(as_text=True)


def test_503_when_database_is_down(client, auth, database_offline):
    database_offline()
    assert client.get("/notifications/1", headers=auth("admin")).status_code == 503


def test_ready_reports_each_dependency(client, monkeypatch):
    monkeypatch.setattr(health, "probe_service", lambda name: {"status": "UP", "latency_ms": 2.0})
    body = client.get("/ready").get_json()
    assert body["status"] == "READY"
    assert set(body["checks"]) == {"database", "logs"}
