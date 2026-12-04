"""API and workflow tests for the Security Playbook and Response Automation Service.

Developed by: Abdul Rahman Habbal
"""

import pytest

from common.errors import ServiceUnavailableError


def set_status(client, auth, action_id, role="analyst", **body):
    return client.put(f"/actions/{action_id}/status", json=body, headers=auth(role))


class TestPlaybooks:
    """POST/GET/DELETE /playbooks."""

    def test_create_playbook(self, client, auth):
        body = {"name": "Account Compromise", "description": "Contain a compromised account quickly.",
                "incident_category": "Account Compromise", "severity": "High"}
        response = client.post("/playbooks", json=body, headers=auth("admin"))
        assert response.status_code == 201 and response.get_json()["data"]["actions"] == []

    def test_duplicate_name_is_case_insensitive(self, client, auth):
        body = {"name": "ransomware response", "description": "Duplicate of the seed playbook.",
                "incident_category": "Malware", "severity": "Critical"}
        assert client.post("/playbooks", json=body, headers=auth("admin")).status_code == 409

    @pytest.mark.parametrize("field,value", [("name", "ab"), ("description", "short"),
                                             ("incident_category", "Bug"), ("severity", "Huge")])
    def test_invalid_playbooks(self, client, auth, field, value):
        body = {"name": "Valid name", "description": "A valid description text.", "incident_category": "Malware",
                "severity": "Low", field: value}
        assert client.post("/playbooks", json=body, headers=auth("admin")).status_code == 400

    def test_list_with_counts_and_filters(self, client, auth):
        body = client.get("/playbooks", headers=auth("auditor")).get_json()
        first = body["data"][0]
        assert first["action_count"] == 5 and first["completed_count"] == 1
        assert client.get("/playbooks?severity=Medium", headers=auth("analyst")).get_json()["count"] == 1

    def test_detail_has_actions_in_order_with_history(self, client, auth):
        data = client.get("/playbooks/1", headers=auth("analyst")).get_json()["data"]
        assert [a["step_number"] for a in data["actions"]] == [1, 2, 3, 4, 5]
        assert [h["new_status"] for h in data["actions"][0]["history"]] == ["Pending", "In Progress", "Completed"]

    def test_delete_cascades(self, client, auth):
        response = client.delete("/playbooks/2", headers=auth("admin"))
        assert response.status_code == 200 and "4 actions" in response.get_json()["message"]
        assert client.put("/actions/6/status", json={"status": "In Progress"},
                          headers=auth("admin")).status_code == 404


class TestActions:
    """POST /playbooks/<id>/actions and PUT /actions/<id>/status."""

    def test_add_action_and_notify_assignee(self, client, auth, playbooks_module):
        body = {"description": "Report to the mail provider", "step_number": 5, "assigned_user_id": 3}
        response = client.post("/playbooks/2/actions", json=body, headers=auth("analyst"))
        assert response.status_code == 201
        assert playbooks_module.stubs["notify"].calls[0][0][0] == 3

    def test_step_numbers_are_unique(self, client, auth):
        response = client.post("/playbooks/2/actions", json={"description": "Duplicate step", "step_number": 1},
                               headers=auth("admin"))
        assert response.status_code == 409

    @pytest.mark.parametrize("assignee", [4, 7, 999])
    def test_assignee_must_be_active_security_staff(self, client, auth, assignee):
        body = {"description": "Some step", "step_number": 9, "assigned_user_id": assignee}
        response = client.post("/playbooks/2/actions", json=body, headers=auth("admin"))
        assert response.status_code == 400

    def test_users_service_down(self, client, auth, playbooks_module, monkeypatch):
        def down(user_id):
            raise ServiceUnavailableError("Users service is unavailable")

        monkeypatch.setattr(playbooks_module, "get_user", down)
        body = {"description": "Some step", "step_number": 9, "assigned_user_id": 2}
        response = client.post("/playbooks/2/actions", json=body, headers=auth("admin"))
        assert response.status_code == 503

    def test_steps_run_in_order(self, client, auth):
        response = set_status(client, auth, 3, status="In Progress", assigned_user_id=2)
        assert response.status_code == 400 and "Step 2 must be completed" in response.get_json()["message"]

    def test_step_needs_an_assignee(self, client, auth):
        assert set_status(client, auth, 6, status="In Progress").status_code == 400

    def test_complete_records_history(self, client, auth):
        data = set_status(client, auth, 2, status="Completed").get_json()["data"]
        assert data["status"] == "Completed" and data["completed_at"]
        assert data["history"][-1]["old_status"] == "In Progress"

    def test_completed_is_final(self, client, auth):
        assert set_status(client, auth, 1, status="Pending").status_code == 400

    def test_completed_at_rules(self, client, auth):
        assert set_status(client, auth, 2, status="Completed", completed_at="2999-01-01").status_code == 400
        assert set_status(client, auth, 6, completed_at="2026-01-01").status_code == 400

    def test_auditor_cannot_update(self, client, auth):
        assert set_status(client, auth, 2, role="auditor", status="Completed").status_code == 403
