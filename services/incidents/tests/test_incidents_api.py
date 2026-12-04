"""API and workflow tests for the Incident Management Service.

Developed by: Yehia Afesh
"""

import pytest

from common.constants import INCIDENT_FLOW
from common.errors import ServiceUnavailableError
from services.incidents.models import Incident


def advance(client, auth, incident_id, status, role="admin"):
    return client.put(f"/incidents/{incident_id}/status", json={"status": status}, headers=auth(role))


class TestCreateAndRetrieve:
    """POST /incidents, GET /incidents, GET /incidents/<id>."""

    def test_employee_reports_an_incident(self, client, auth, incident_body):
        response = client.post("/incidents", json=incident_body, headers=auth("employee"))
        data = response.get_json()["data"]
        assert response.status_code == 201
        assert data["status"] == "Open" and data["reporter_id"] == 4 and data["notes"] == []

    def test_critical_incident_alerts_administrators(self, client, auth, incident_body, incidents_module):
        incident_body["severity"] = "Critical"
        client.post("/incidents", json=incident_body, headers=auth("employee"))
        args, _ = incidents_module.stubs["notify_role"].calls[0]
        assert args[0] == "Security Administrator" and args[3] == "Security Alert"

    @pytest.mark.parametrize("field,value", [("title", "Hi"), ("description", "too short"), ("category", "Bug"),
                                             ("severity", "Severe"), ("asset_id", "3"), ("asset_id", 0)])
    def test_invalid_reports(self, client, auth, incident_body, field, value):
        incident_body[field] = value
        assert client.post("/incidents", json=incident_body, headers=auth("employee")).status_code == 400

    def test_unknown_asset(self, client, auth, incident_body):
        incident_body["asset_id"] = 999
        assert client.post("/incidents", json=incident_body, headers=auth("admin")).status_code == 400

    def test_analyst_cannot_report(self, client, auth, incident_body):
        assert client.post("/incidents", json=incident_body, headers=auth("analyst")).status_code == 403

    def test_list_newest_first_with_filters(self, client, auth):
        body = client.get("/incidents?severity=High", headers=auth("auditor")).get_json()
        assert [i["incident_id"] for i in body["data"]] == [2]
        assert client.get("/incidents?status=Done", headers=auth("admin")).status_code == 400

    def test_list_includes_note_counts(self, client, auth):
        data = {i["incident_id"]: i for i in client.get("/incidents", headers=auth("admin")).get_json()["data"]}
        assert data[2]["notes_count"] == 1 and data[1]["notes_count"] == 0

    def test_access_rules_on_one_incident(self, client, auth):
        assert client.get("/incidents/2", headers=auth("analyst")).status_code == 200
        assert client.get("/incidents/3", headers=auth("analyst")).status_code == 403
        assert client.get("/incidents/1", headers=auth("employee")).status_code == 200
        assert client.get("/incidents/2", headers=auth("employee")).status_code == 403
        assert client.get("/incidents/99", headers=auth("auditor")).status_code == 404


class TestAssignment:
    """PUT /incidents/<id>/assign."""

    def test_assign_to_active_analyst_notifies_them(self, client, auth, incidents_module):
        response = client.put("/incidents/1/assign", json={"analyst_id": 3}, headers=auth("admin"))
        assert response.status_code == 200
        assert response.get_json()["data"]["assigned_analyst"]["user_id"] == 3
        assert incidents_module.stubs["notify"].calls[0][0][0] == 3

    @pytest.mark.parametrize("analyst_id,status", [(4, 400), (999, 404), ("3", 400)])
    def test_invalid_assignees(self, client, auth, analyst_id, status):
        assert client.put("/incidents/1/assign", json={"analyst_id": analyst_id},
                          headers=auth("admin")).status_code == status

    def test_closed_incident_cannot_be_reassigned(self, client, auth):
        assert client.put("/incidents/4/assign", json={"analyst_id": 3}, headers=auth("admin")).status_code == 400

    def test_users_service_unavailable(self, client, auth, incidents_module, monkeypatch):
        def down(user_id):
            raise ServiceUnavailableError("Users service is unavailable")

        monkeypatch.setattr(incidents_module, "get_user", down)
        assert client.put("/incidents/1/assign", json={"analyst_id": 3}, headers=auth("admin")).status_code == 503


class TestLifecycle:
    """PUT /incidents/<id>/status and POST /incidents/<id>/notes."""

    def test_full_lifecycle_after_assignment(self, client, auth):
        client.put("/incidents/1/assign", json={"analyst_id": 2}, headers=auth("admin"))
        for status in INCIDENT_FLOW[1:]:
            assert advance(client, auth, 1, status, "analyst").status_code == 200
        data = client.get("/incidents/1", headers=auth("admin")).get_json()["data"]
        assert data["status"] == "Closed" and data["resolved_at"]

    def test_investigation_needs_an_analyst(self, client, auth):
        response = advance(client, auth, 1, "Under Investigation")
        assert response.status_code == 400 and "Assign an analyst" in response.get_json()["message"]

    def test_statuses_cannot_be_skipped(self, client, auth):
        response = advance(client, auth, 2, "Resolved")
        assert response.status_code == 400 and "Next allowed status: Mitigated" in response.get_json()["message"]

    def test_closed_is_final(self, client, auth):
        assert advance(client, auth, 4, "Open").status_code == 400

    def test_analyst_can_only_update_own_incidents(self, client, auth):
        assert advance(client, auth, 3, "Closed", "analyst").status_code == 403

    def test_reporter_is_notified(self, client, auth, incidents_module):
        advance(client, auth, 2, "Mitigated", "analyst")
        assert incidents_module.stubs["notify"].calls[0][0][0] == 5

    def test_analyst_adds_note(self, client, auth):
        response = client.post("/incidents/2/notes", json={"content": "Blocked contractor VPN account."},
                               headers=auth("analyst"))
        assert response.status_code == 201 and response.get_json()["data"]["analyst_name"] == "Omar Saleh"

    def test_notes_rules(self, client, auth):
        assert client.post("/incidents/4/notes", json={"content": "Late note here"},
                           headers=auth("analyst")).status_code == 400
        assert client.post("/incidents/2/notes", json={"content": "abc"}, headers=auth("analyst")).status_code == 400
        assert client.post("/incidents/3/notes", json={"content": "Not my incident"},
                           headers=auth("analyst")).status_code == 403


def test_incident_model():
    incident = Incident(1, "t", "d", "Malware", "Low", 4, 2, None, "Closed")
    assert incident.is_closed() and incident.to_dict()["assigned_analyst"] is None