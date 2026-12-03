"""API and business-rule tests for the Security Audit Logging Service.

Developed by: Hassane El Khatib
"""

import sqlite3

import pytest

from common.db import Database
from services.logs.app import normalise_action
from services.logs.repository import LogRepository

from .conftest import SERVICE_HEADERS


class TestCreateLog:
    """POST /logs."""

    def test_service_call_creates_a_record(self, make_log):
        log = make_log(action="asset created", user_id=None, service="assets")
        assert log["action"] == "ASSET_CREATED"
        assert log["user_id"] is None and log["timestamp"]

    def test_admin_must_give_user_id(self, client, auth):
        body = {"action": "MANUAL", "description": "Manual entry", "severity": "Warning", "related_service": "logs"}
        response = client.post("/logs", json=body, headers=auth("admin"))
        assert response.status_code == 400
        assert "user_id is required" in response.get_json()["errors"]

    def test_admin_creates_manual_record(self, client, auth):
        body = {"user_id": 2, "action": "MANUAL_REVIEW", "description": "Manual entry", "severity": "Warning",
                "related_service": "logs"}
        response = client.post("/logs", json=body, headers=auth("admin"))
        assert response.status_code == 201
        assert response.get_json()["data"]["username"] == "analyst1"

    @pytest.mark.parametrize("field,value", [("severity", "Panic"), ("related_service", "printer"),
                                             ("user_id", "one"), ("user_id", 0), ("description", "ab")])
    def test_invalid_values(self, client, field, value):
        body = {"user_id": 1, "action": "X_TEST", "description": "valid text", "severity": "Information",
                "related_service": "users", field: value}
        assert client.post("/logs", json=body, headers=SERVICE_HEADERS).status_code == 400

    def test_unknown_user_id(self, client):
        body = {"user_id": 999, "action": "X_TEST", "description": "valid text", "severity": "Information",
                "related_service": "users"}
        response = client.post("/logs", json=body, headers=SERVICE_HEADERS)
        assert response.status_code == 400
        assert "does not exist" in response.get_json()["message"]

    def test_analyst_cannot_create_logs(self, client, auth):
        assert client.post("/logs", json={"action": "X"}, headers=auth("analyst")).status_code == 403

    @pytest.mark.parametrize("raw,expected", [("login failed", "LOGIN_FAILED"), ("role-changed", "ROLE_CHANGED"),
                                              ("  user   deleted ", "USER_DELETED")])
    def test_action_normalisation(self, raw, expected, test_db):
        assert normalise_action(raw) == expected


class TestReadLogs:
    """GET /logs, /logs/<id>, /logs/user/<id>."""

    def test_newest_first_and_limit(self, client, auth, make_log):
        for action in ("FIRST", "SECOND", "THIRD"):
            make_log(action=action)
        body = client.get("/logs?limit=2", headers=auth("auditor")).get_json()
        assert [log["action"] for log in body["data"]] == ["THIRD", "SECOND"]

    @pytest.mark.parametrize("limit", ["0", "501", "ten", "-3"])
    def test_limit_boundaries(self, client, auth, limit):
        assert client.get(f"/logs?limit={limit}", headers=auth("admin")).status_code == 400

    def test_limit_upper_boundary_is_accepted(self, client, auth):
        assert client.get("/logs?limit=500", headers=auth("admin")).status_code == 200

    def test_specific_log(self, client, auth, make_log):
        log = make_log()
        assert client.get(f"/logs/{log['log_id']}", headers=auth("analyst")).status_code == 200
        assert client.get("/logs/9999", headers=auth("analyst")).status_code == 404

    def test_regular_user_cannot_read_logs(self, client, auth):
        assert client.get("/logs", headers=auth("employee")).status_code == 403

    def test_logs_by_user(self, client, auth, make_log):
        make_log(user_id=2)
        make_log(user_id=3)
        body = client.get("/logs/user/2", headers=auth("admin")).get_json()
        assert body["count"] == 1 and body["data"][0]["user_id"] == 2

    def test_user_without_logs(self, client, auth):
        body = client.get("/logs/user/5", headers=auth("admin")).get_json()
        assert body["count"] == 0 and body["message"] == "No logs found for user 5"

    def test_logs_of_unknown_user(self, client, auth):
        assert client.get("/logs/user/999", headers=auth("admin")).status_code == 404


class TestSearchLogs:
    """GET /logs/search."""

    def test_at_least_one_filter_is_required(self, client, auth):
        assert client.get("/logs/search", headers=auth("admin")).status_code == 400

    def test_combined_filters(self, client, auth, make_log):
        make_log(action="LOGIN_FAILED", severity="Warning", user_id=4)
        make_log(action="LOGIN_FAILED", severity="Warning", user_id=5)
        make_log(action="LOGIN_SUCCESS", user_id=4)
        body = client.get("/logs/search?action=login failed&user_id=4", headers=auth("auditor")).get_json()
        assert body["count"] == 1

    def test_date_range(self, client, auth, make_log):
        make_log()
        with Database.session() as connection:
            today = connection.execute("SELECT date('now', 'localtime')").fetchone()[0]
        body = client.get(f"/logs/search?from={today}&to={today}", headers=auth("admin")).get_json()
        assert body["count"] == 1
        assert client.get("/logs/search?date=2000-01-01", headers=auth("admin")).get_json()["count"] == 0

    def test_from_after_to(self, client, auth):
        response = client.get("/logs/search?from=2026-12-31&to=2026-01-01", headers=auth("admin"))
        assert response.status_code == 400

    @pytest.mark.parametrize("query", ["date=31-12-2026", "date=2026-12-31 10:00:00", "severity=Loud",
                                       "related_service=x", "user_id=abc", "colour=red"])
    def test_invalid_filters(self, client, auth, query):
        assert client.get(f"/logs/search?{query}", headers=auth("admin")).status_code == 400


class TestDeleteAndImmutability:
    """DELETE /logs/<id> and the immutability guarantees."""

    def test_admin_deletes_and_the_deletion_is_audited(self, client, auth, make_log, audit):
        log = make_log()
        assert client.delete(f"/logs/{log['log_id']}", headers=auth("admin")).status_code == 200
        assert "LOG_DELETED" in audit.actions()
        assert client.delete(f"/logs/{log['log_id']}", headers=auth("admin")).status_code == 404

    def test_auditor_cannot_delete(self, client, auth, make_log):
        log = make_log()
        assert client.delete(f"/logs/{log['log_id']}", headers=auth("auditor")).status_code == 403

    def test_repository_refuses_updates(self):
        with pytest.raises(NotImplementedError):
            LogRepository().update(1, {"action": "X"})

    def test_database_trigger_blocks_edits(self, make_log):
        log = make_log()
        with pytest.raises(sqlite3.DatabaseError, match="cannot be modified"):
            with Database.session() as connection:
                connection.execute("UPDATE logs SET action = 'HIDDEN' WHERE log_id = ?", (log["log_id"],))
