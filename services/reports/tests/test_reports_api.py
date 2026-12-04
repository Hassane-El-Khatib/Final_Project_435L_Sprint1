"""Report content and access tests for the Security Reports Service.

The expected numbers come from database/seed.sql, so every report is checked against known data.
Developed by: Abdul Rahman Habbal
"""

import pytest

from common.errors import ValidationError
from services.reports.repository import ReportRepository

REPORTS = ["summary", "incidents", "assets", "threats", "vulnerabilities", "activity"]


@pytest.mark.parametrize("name", REPORTS)
def test_admin_and_auditor_can_generate_every_report(client, auth, name):
    for role in ("admin", "auditor"):
        body = client.get(f"/reports/{name}", headers=auth(role)).get_json()
        assert body["status"] == "success" and body["generated_by"] in ("admin", "auditor1")


@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_other_roles_are_forbidden(client, auth, role):
    assert client.get("/reports/summary", headers=auth(role)).status_code == 403


def test_summary_numbers(client, auth):
    data = client.get("/reports/summary", headers=auth("admin")).get_json()["data"]
    assert data["users"] == 8 and data["assets"] == 8 and data["total_incidents"] == 4
    assert data["open_incidents"] == 2 and data["critical_threats"] == 1
    assert data["open_vulnerabilities"] == 3 and data["critical_vulnerabilities"] == 2
    assert data["incidents_by_severity"] == {"Low": 1, "Medium": 1, "High": 1, "Critical": 1}
    assert data["users_by_role"] == {"Security Administrator": 1, "Security Analyst": 2, "Regular User": 4,
                                     "Auditor": 1}


def test_incident_report(client, auth):
    data = client.get("/reports/incidents", headers=auth("auditor")).get_json()["data"]
    assert data["unassigned_incidents"] == 1
    assert data["by_status"]["Closed"] == 1 and data["by_status"]["Mitigated"] == 0
    assert data["by_category"]["Phishing"] == 1 and data["by_category"]["Other"] == 0


def test_asset_report(client, auth):
    data = client.get("/reports/assets", headers=auth("admin")).get_json()["data"]
    assert data["critical_assets"]["count"] == 2
    assert data["by_type"]["Server"] == 2 and data["by_status"]["Under Maintenance"] == 1


def test_threat_report_recent_first(client, auth):
    data = client.get("/reports/threats", headers=auth("admin")).get_json()["data"]
    assert data["total_threats"] == 8 and [t["threat_id"] for t in data["recent_threats"]] == [8, 7, 6, 5, 4]


def test_vulnerability_report(client, auth):
    data = client.get("/reports/vulnerabilities", headers=auth("admin")).get_json()["data"]
    assert data["average_cvss"] == 7.9 and data["critical_vulnerabilities"]["count"] == 2


def test_activity_report_counts_logins(client, auth, add_logs):
    add_logs("LOGIN_SUCCESS", "LOGIN_SUCCESS", "LOGIN_FAILED", "UNAUTHORIZED_ACCESS")
    data = client.get("/reports/activity", headers=auth("admin")).get_json()["data"]
    assert data["login_attempts"] == 3 and data["failed_logins"] == 1 and data["unauthorized_attempts"] == 1
    assert data["most_performed_actions"][0] == {"action": "LOGIN_SUCCESS", "count": 2}


def test_empty_activity(client, auth):
    data = client.get("/reports/activity", headers=auth("admin")).get_json()["data"]
    assert data["total_activities"] == 0 and data["most_performed_actions"] == []


def test_reports_take_no_parameters(client, auth):
    assert client.get("/reports/assets?format=csv", headers=auth("admin")).status_code == 400


def test_repository_whitelist(test_db):
    with pytest.raises(ValidationError):
        ReportRepository().group_count("users", "password_hash")
    with pytest.raises(ValidationError):
        ReportRepository().count("sqlite_master")
