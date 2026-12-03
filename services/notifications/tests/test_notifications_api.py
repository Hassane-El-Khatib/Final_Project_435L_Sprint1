"""API and business-rule tests for the Notification and Alert Management Service.

Developed by: Hassane El Khatib
"""

import pytest

from services.notifications.models import Notification

from .conftest import SERVICE_HEADERS


class TestCreate:
    """POST /notifications."""

    def test_service_creates_unread_notification(self, notify):
        created = notify(user_id=4)
        assert created["status"] == "Unread" and created["read_at"] is None

    def test_admin_creation_is_audited(self, client, auth, audit):
        body = {"user_id": 4, "title": "Policy update", "message": "Read the new policy",
                "notification_type": "System Notification", "severity": "Low"}
        assert client.post("/notifications", json=body, headers=auth("admin")).status_code == 201
        assert "NOTIFICATION_CREATED" in audit.actions()

    def test_service_creation_is_not_double_logged(self, notify, audit):
        notify()
        assert "NOTIFICATION_CREATED" not in audit.actions()

    @pytest.mark.parametrize("field,value", [("severity", "Urgent"), ("notification_type", "Spam"),
                                             ("user_id", "4"), ("title", "ab"), ("message", "")])
    def test_invalid_fields(self, client, field, value):
        body = {"user_id": 4, "title": "Valid title", "message": "Valid message",
                "notification_type": "Security Alert", "severity": "High", field: value}
        assert client.post("/notifications", json=body, headers=SERVICE_HEADERS).status_code == 400

    def test_unknown_recipient(self, client):
        body = {"user_id": 999, "title": "Valid title", "message": "Valid message",
                "notification_type": "Security Alert", "severity": "High"}
        assert client.post("/notifications", json=body, headers=SERVICE_HEADERS).status_code == 400

    def test_analyst_cannot_create(self, client, auth):
        assert client.post("/notifications", json={"user_id": 2}, headers=auth("analyst")).status_code == 403


class TestReadAndOwnership:
    """GET /notifications/user/<id>, GET /notifications/<id>, PUT /notifications/<id>/read."""

    def test_user_reads_own_notifications_with_unread_count(self, client, auth, notify):
        notify(user_id=4)
        body = client.get("/notifications/user/4", headers=auth("employee")).get_json()
        assert body["count"] == 2 and body["unread_count"] == 2

    def test_newest_first(self, client, auth, notify):
        notify(user_id=4, title="Newest alert")
        body = client.get("/notifications/user/4", headers=auth("employee")).get_json()
        assert body["data"][0]["title"] == "Newest alert"

    def test_status_filter(self, client, auth):
        body = client.get("/notifications/user/3?status=Read", headers=auth("admin")).get_json()
        assert body["count"] == 1 and body["data"][0]["status"] == "Read"

    def test_user_cannot_read_others(self, client, auth):
        assert client.get("/notifications/user/5", headers=auth("employee")).status_code == 403
        assert client.get("/notifications/2", headers=auth("employee")).status_code == 403

    def test_auditor_reads_anyone(self, client, auth):
        assert client.get("/notifications/user/2", headers=auth("auditor")).status_code == 200

    def test_empty_result_message(self, client, auth):
        body = client.get("/notifications/user/6", headers=auth("auditor")).get_json()
        assert body["count"] == 0 and body["message"] == "No notifications for user 6"

    def test_unknown_user_and_notification(self, client, auth):
        assert client.get("/notifications/user/999", headers=auth("admin")).status_code == 404
        assert client.get("/notifications/999", headers=auth("admin")).status_code == 404

    def test_mark_read_sets_date_once(self, client, auth):
        first = client.put("/notifications/2/read", headers=auth("analyst")).get_json()["data"]
        again = client.put("/notifications/2/read", headers=auth("analyst")).get_json()
        assert first["status"] == "Read" and first["read_at"]
        assert again["message"] == "Notification was already read"
        assert again["data"]["read_at"] == first["read_at"]

    def test_auditor_cannot_mark_read(self, client, auth):
        assert client.put("/notifications/2/read", headers=auth("auditor")).status_code == 403


class TestSearchAndDelete:
    """GET /notifications/search and DELETE /notifications/<id>."""

    def test_admin_search_by_type_and_severity(self, client, auth, notify):
        notify(user_id=4, severity="Critical", notification_type="Threat Alert")
        body = client.get("/notifications/search?notification_type=Threat Alert&severity=Critical",
                          headers=auth("admin")).get_json()
        assert body["count"] == 2

    def test_analyst_search_is_limited_to_self(self, client, auth, notify):
        notify(user_id=3, severity="High")
        body = client.get("/notifications/search?severity=High", headers=auth("analyst")).get_json()
        assert {item["user_id"] for item in body["data"]} == {2}
        assert client.get("/notifications/search?user_id=3", headers=auth("analyst")).status_code == 403

    def test_search_needs_a_filter(self, client, auth):
        assert client.get("/notifications/search", headers=auth("admin")).status_code == 400

    def test_delete_by_admin_only(self, client, auth, audit):
        assert client.delete("/notifications/1", headers=auth("auditor")).status_code == 403
        assert client.delete("/notifications/1", headers=auth("admin")).status_code == 200
        assert "NOTIFICATION_DELETED" in audit.actions()
        assert client.delete("/notifications/1", headers=auth("admin")).status_code == 404


def test_model_read_state():
    note = Notification(1, 2, "t", "m", "Security Alert", "High", "Unread")
    assert not note.is_read()
    assert note.to_dict()["status"] == "Unread"
