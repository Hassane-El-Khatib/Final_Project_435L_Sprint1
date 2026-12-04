"""API and rule tests for the Vulnerability Management Service.

Developed by: Yehia Afesh
"""

import pytest

from common.errors import ValidationError
from services.vulnerabilities.app import check_severity_matches, validate_cve
from services.vulnerabilities.models import Vulnerability


class TestSeverityRules:
    """CVSS v3 bands and CVE format, tested without HTTP."""

    @pytest.mark.parametrize("score,severity", [(0.0, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
                                                (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical")])
    def test_band_boundaries(self, score, severity):
        assert Vulnerability.expected_severity(score) == severity

    def test_mismatch_raises(self):
        with pytest.raises(ValidationError, match="expected Critical"):
            check_severity_matches(9.8, "High")

    @pytest.mark.parametrize("value", ["CVE-21-1", "CVE-2021-123", "2021-44228", "CVE-2021-12345678"])
    def test_bad_cve_formats(self, value):
        with pytest.raises(ValidationError):
            validate_cve(value)

    def test_cve_is_upper_cased(self):
        assert validate_cve(" cve-2021-44228 ") == "CVE-2021-44228"


class TestCreate:
    """POST /vulnerabilities."""

    def test_admin_records_a_vulnerability_and_admins_are_alerted(self, client, auth, vuln_body,
                                                                  vulnerabilities_module):
        response = client.post("/vulnerabilities", json=vuln_body, headers=auth("admin"))
        data = response.get_json()["data"]
        assert response.status_code == 201
        assert data["cve_id"] == "CVE-2024-6387" and data["asset"]["asset_name"] == "HR-WS-07"
        assert vulnerabilities_module.stubs["notify_role"].calls

    def test_medium_severity_does_not_alert(self, client, auth, vuln_body, vulnerabilities_module):
        vuln_body.update(cvss_score=5.0, severity="Medium")
        client.post("/vulnerabilities", json=vuln_body, headers=auth("admin"))
        assert not vulnerabilities_module.stubs["notify_role"].calls

    def test_same_cve_on_same_asset_conflicts(self, client, auth, vuln_body):
        vuln_body.update(cve_id="CVE-2021-44228", cvss_score=10.0, severity="Critical", asset_id=3)
        assert client.post("/vulnerabilities", json=vuln_body, headers=auth("admin")).status_code == 409

    @pytest.mark.parametrize("field,value", [("cvss_score", 10.1), ("cvss_score", -1), ("cvss_score", "8"),
                                             ("severity", "Low"), ("asset_id", 999), ("cve_id", "LOG4SHELL")])
    def test_invalid_values(self, client, auth, vuln_body, field, value):
        vuln_body[field] = value
        assert client.post("/vulnerabilities", json=vuln_body, headers=auth("admin")).status_code == 400

    def test_analyst_cannot_create(self, client, auth, vuln_body):
        assert client.post("/vulnerabilities", json=vuln_body, headers=auth("analyst")).status_code == 403


class TestUpdate:
    """PUT /vulnerabilities/<id>."""

    def test_status_moves_one_step(self, client, auth):
        response = client.put("/vulnerabilities/1", json={"status": "Under Investigation"}, headers=auth("analyst"))
        assert response.status_code == 200 and response.get_json()["data"]["status"] == "Under Investigation"

    def test_resolving_sets_resolved_at(self, client, auth):
        data = client.put("/vulnerabilities/2", json={"status": "Resolved"}, headers=auth("admin")).get_json()["data"]
        assert data["resolved_at"]

    def test_skipping_is_refused(self, client, auth):
        assert client.put("/vulnerabilities/1", json={"status": "Resolved"}, headers=auth("admin")).status_code == 400

    def test_score_and_severity_must_stay_consistent(self, client, auth):
        assert client.put("/vulnerabilities/1", json={"cvss_score": 5.0}, headers=auth("admin")).status_code == 400
        ok = client.put("/vulnerabilities/1", json={"cvss_score": 5.0, "severity": "Medium"}, headers=auth("admin"))
        assert ok.status_code == 200

    def test_resolved_at_only_for_resolved(self, client, auth):
        response = client.put("/vulnerabilities/1", json={"resolved_at": "2026-01-01"}, headers=auth("admin"))
        assert response.status_code == 400

    def test_no_change(self, client, auth):
        response = client.put("/vulnerabilities/1", json={"severity": "Critical"}, headers=auth("admin"))
        assert response.get_json()["message"] == "No changes were made"


class TestReadSearchDelete:
    """GET, search and DELETE."""

    def test_list_and_filter(self, client, auth):
        assert client.get("/vulnerabilities", headers=auth("auditor")).get_json()["count"] == 5
        body = client.get("/vulnerabilities?status=Open", headers=auth("analyst")).get_json()
        assert [v["vulnerability_id"] for v in body["data"]] == [1]

    def test_search_partial_cve_and_asset(self, client, auth):
        body = client.get("/vulnerabilities/search?cve_id=2021", headers=auth("analyst")).get_json()
        assert {v["cve_id"] for v in body["data"]} == {"CVE-2021-3449", "CVE-2021-44228"}
        body = client.get("/vulnerabilities/search?asset_id=8&severity=Critical", headers=auth("admin")).get_json()
        assert body["count"] == 1

    def test_search_exact_cve(self, client, auth):
        body = client.get("/vulnerabilities/search?cve_id=cve-2020-1472", headers=auth("analyst")).get_json()
        assert [v["vulnerability_id"] for v in body["data"]] == [1]

    def test_search_requires_a_filter(self, client, auth):
        assert client.get("/vulnerabilities/search", headers=auth("admin")).status_code == 400

    def test_get_one_and_missing(self, client, auth):
        assert client.get("/vulnerabilities/4", headers=auth("auditor")).status_code == 200
        assert client.get("/vulnerabilities/40", headers=auth("auditor")).status_code == 404

    def test_delete_only_by_admin(self, client, auth):
        assert client.delete("/vulnerabilities/5", headers=auth("analyst")).status_code == 403
        assert client.delete("/vulnerabilities/5", headers=auth("admin")).status_code == 200
