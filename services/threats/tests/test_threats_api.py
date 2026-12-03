"""API and validation tests for the Threat Intelligence Service.

Developed by: Abdul Rahman Habbal
"""

import pytest

from common.errors import ValidationError
from services.threats.models import ThreatValueValidator

validator = ThreatValueValidator()


class TestValueRules:
    """Per-type validation of threat values, without HTTP."""

    @pytest.mark.parametrize("threat_type,value,expected", [
        ("IP Address", " 2001:DB8::1 ", "2001:db8::1"),
        ("Domain", "Evil-Example.COM.", "evil-example.com"),
        ("File Hash", "44D88612FEA8A8F36DE82E1278ABB02F", "44d88612fea8a8f36de82e1278abb02f"),
        ("Malware Signature", "Emotet.Loader", "Emotet.Loader"),
        ("Other", "User-Agent: curl/8", "User-Agent: curl/8"),
    ])
    def test_valid_values_are_normalised(self, threat_type, value, expected):
        assert validator.validate(threat_type, value) == expected

    @pytest.mark.parametrize("threat_type,value", [
        ("IP Address", "300.1.1.1"), ("Domain", "http://evil.com/path"), ("Domain", "localhost"),
        ("File Hash", "abc123"), ("File Hash", "z" * 32), ("Malware Signature", "ab"), ("Other", "  "),
    ])
    def test_invalid_values_raise(self, threat_type, value):
        with pytest.raises(ValidationError):
            validator.validate(threat_type, value)

    def test_hash_lengths(self):
        for length in (32, 40, 64):
            assert validator.validate("File Hash", "a" * length) == "a" * length
        with pytest.raises(ValidationError):
            validator.validate("File Hash", "a" * 63)


class TestCreateAndSearch:
    """POST /threats, GET /threats, GET /threats/search."""

    def test_admin_adds_indicator(self, client, auth, threat_body, threats_module):
        response = client.post("/threats", json=threat_body, headers=auth("admin"))
        assert response.status_code == 201 and response.get_json()["data"]["added_by_name"] == "Rana Khoury"
        assert not threats_module.stubs["notify_role"].calls

    def test_high_severity_alerts_admins_and_analysts(self, client, auth, threat_body, threats_module):
        threat_body["severity"] = "Critical"
        client.post("/threats", json=threat_body, headers=auth("admin"))
        roles = [args[0] for args, _ in threats_module.stubs["notify_role"].calls]
        assert roles == ["Security Administrator", "Security Analyst"]

    def test_duplicate_after_normalisation(self, client, auth, threat_body):
        threat_body.update(threat_type="Domain", threat_value="SECURE-LOGIN-EXAMPLE.NET")
        response = client.post("/threats", json=threat_body, headers=auth("admin"))
        assert response.status_code == 409 and "threat 3" in response.get_json()["message"]

    def test_analyst_cannot_add(self, client, auth, threat_body):
        assert client.post("/threats", json=threat_body, headers=auth("analyst")).status_code == 403

    def test_list_newest_first(self, client, auth):
        body = client.get("/threats", headers=auth("auditor")).get_json()
        assert body["count"] == 8 and body["data"][0]["threat_id"] == 8

    def test_search_combined(self, client, auth):
        body = client.get("/threats/search?threat_type=Domain&severity=High", headers=auth("analyst")).get_json()
        assert [t["threat_id"] for t in body["data"]] == [3]
        body = client.get("/threats/search?source=virus", headers=auth("admin")).get_json()
        assert body["count"] == 2

    def test_auditor_cannot_search(self, client, auth):
        assert client.get("/threats/search?severity=High", headers=auth("auditor")).status_code == 403

    def test_search_validation(self, client, auth):
        assert client.get("/threats/search", headers=auth("admin")).status_code == 400
        assert client.get("/threats/search?threat_type=URL", headers=auth("admin")).status_code == 400


class TestUpdateAndDelete:
    """PUT and DELETE /threats/<id>."""

    def test_update_severity(self, client, auth):
        response = client.put("/threats/4", json={"severity": "High"}, headers=auth("admin"))
        assert response.status_code == 200 and response.get_json()["data"]["severity"] == "High"

    def test_value_is_immutable(self, client, auth):
        assert client.put("/threats/4", json={"threat_value": "x.org"}, headers=auth("admin")).status_code == 400

    def test_empty_update(self, client, auth):
        assert client.put("/threats/4", json={"colour": "red"}, headers=auth("admin")).status_code == 400

    def test_delete_and_missing(self, client, auth, audit):
        assert client.delete("/threats/5", headers=auth("admin")).status_code == 200
        assert "THREAT_DELETED" in audit.actions()
        assert client.get("/threats/5", headers=auth("admin")).status_code == 404
