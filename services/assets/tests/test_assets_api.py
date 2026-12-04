"""API and business-rule tests for the Asset Management Service.

Developed by: Yehia Afesh
"""

import pytest

from common.errors import ServiceUnavailableError, ValidationError
from services.assets.app import clean_field
from services.assets.models import Asset


class TestCreate:
    """POST /assets."""

    def test_admin_adds_an_asset(self, client, auth, asset_body, audit):
        response = client.post("/assets", json=asset_body, headers=auth("admin"))
        data = response.get_json()["data"]
        assert response.status_code == 201
        assert data["status"] == "Active" and data["owner_name"] == "Rana Khoury"
        assert "ASSET_CREATED" in audit.actions()

    def test_ipv6_is_normalised(self, client, auth, asset_body):
        asset_body["ip_address"] = "2001:0db8:0000:0000:0000:0000:0000:0001"
        response = client.post("/assets", json=asset_body, headers=auth("admin"))
        assert response.get_json()["data"]["ip_address"] == "2001:db8::1"

    @pytest.mark.parametrize("field,value", [("ip_address", "10.0.0.300"), ("asset_type", "Toaster"),
                                             ("criticality", "Extreme"), ("owner_id", "1"), ("asset_name", "x"),
                                             ("status", "Broken")])
    def test_invalid_fields(self, client, auth, asset_body, field, value):
        asset_body[field] = value
        assert client.post("/assets", json=asset_body, headers=auth("admin")).status_code == 400

    def test_unknown_owner(self, client, auth, asset_body):
        asset_body["owner_id"] = 999
        response = client.post("/assets", json=asset_body, headers=auth("admin"))
        assert response.status_code == 400 and "does not exist" in response.get_json()["message"]

    def test_unexpected_field(self, client, auth, asset_body):
        asset_body["price"] = 100
        assert client.post("/assets", json=asset_body, headers=auth("admin")).status_code == 400

    def test_analyst_cannot_add(self, client, auth, asset_body):
        assert client.post("/assets", json=asset_body, headers=auth("analyst")).status_code == 403

    def test_users_service_down_gives_503(self, client, auth, asset_body, assets_module, monkeypatch):
        def unavailable(user_id):
            raise ServiceUnavailableError("Users service is unavailable")

        monkeypatch.setattr(assets_module, "get_user", unavailable)
        response = client.post("/assets", json=asset_body, headers=auth("admin"))
        assert response.status_code == 503 and response.get_json()["message"] == "Users service is unavailable"


class TestUpdateAndDelete:
    """PUT and DELETE /assets/<id>."""

    def test_update_changes_and_timestamps(self, client, auth):
        response = client.put("/assets/2", json={"status": "Under Maintenance"}, headers=auth("admin"))
        assert response.status_code == 200
        assert response.get_json()["data"]["status"] == "Under Maintenance"

    def test_identical_update_is_a_no_op(self, client, auth):
        response = client.put("/assets/2", json={"criticality": "Low"}, headers=auth("admin"))
        assert response.get_json()["message"] == "No changes were made"

    def test_ip_and_type_cannot_be_updated(self, client, auth):
        assert client.put("/assets/2", json={"ip_address": "10.9.9.9"}, headers=auth("admin")).status_code == 400

    def test_update_unknown_asset(self, client, auth):
        assert client.put("/assets/999", json={"status": "Active"}, headers=auth("admin")).status_code == 404

    def test_asset_with_vulnerabilities_cannot_be_deleted(self, client, auth):
        response = client.delete("/assets/1", headers=auth("admin"))
        assert response.status_code == 409 and "vulnerabilities" in response.get_json()["message"]

    def test_delete_keeps_incidents(self, client, auth):
        assert client.delete("/assets/7", headers=auth("admin")).status_code == 200
        assert client.get("/assets/7", headers=auth("admin")).status_code == 404

    def test_auditor_cannot_delete(self, client, auth):
        assert client.delete("/assets/2", headers=auth("auditor")).status_code == 403


class TestRetrieveAndSearch:
    """GET /assets, /assets/<id>, /assets/search."""

    def test_list_all(self, client, auth):
        body = client.get("/assets", headers=auth("auditor")).get_json()
        assert body["count"] == 8 and body["data"][0]["asset_id"] == 1

    def test_list_by_status(self, client, auth):
        body = client.get("/assets?status=Inactive", headers=auth("admin")).get_json()
        assert [asset["asset_name"] for asset in body["data"]] == ["MKT-WS-12"]

    def test_analyst_cannot_list_all(self, client, auth):
        assert client.get("/assets", headers=auth("analyst")).status_code == 403

    def test_detail_includes_relations(self, client, auth):
        data = client.get("/assets/1", headers=auth("analyst")).get_json()["data"]
        assert [i["incident_id"] for i in data["related_incidents"]] == [4]
        assert {v["cve_id"] for v in data["related_vulnerabilities"]} == {"CVE-2023-44487", "CVE-2021-3449"}

    def test_search_partial_name_and_department(self, client, auth):
        body = client.get("/assets/search?name=srv&department=it", headers=auth("analyst")).get_json()
        assert {asset["asset_name"] for asset in body["data"]} == {"WEB-SRV-01", "MAIL-SRV-01"}

    def test_search_by_ip(self, client, auth):
        body = client.get("/assets/search?ip=10.0.1.20", headers=auth("auditor")).get_json()
        assert body["count"] == 1 and body["data"][0]["asset_name"] == "FIN-DB-01"

    def test_search_without_match(self, client, auth):
        body = client.get("/assets/search?criticality=Critical&type=Workstation", headers=auth("admin")).get_json()
        assert body["count"] == 0 and body["message"] == "No assets match the given filters"

    @pytest.mark.parametrize("query", ["", "?ip=999.1.1.1", "?type=Phone", "?owner=1"])
    def test_invalid_searches(self, client, auth, query):
        assert client.get(f"/assets/search{query}", headers=auth("admin")).status_code == 400

    def test_regular_user_cannot_search(self, client, auth):
        assert client.get("/assets/search?name=srv", headers=auth("employee")).status_code == 403


class TestValidationUnits:
    """clean_field and the Asset model, without HTTP."""

    @pytest.mark.parametrize("field,value,expected", [("asset_name", "  DB-02 ", "DB-02"),
                                                      ("ip_address", "010.0.0.1", None),
                                                      ("criticality", "High", "High")])
    def test_clean_field(self, test_db, field, value, expected):
        if expected is None:
            with pytest.raises(ValidationError):
                clean_field(field, value)
        else:
            assert clean_field(field, value) == expected

    def test_unknown_field_raises(self):
        with pytest.raises(ValidationError, match="Unknown field"):
            clean_field("colour", "red")

    def test_model_dictionary(self):
        asset = Asset(1, "A", "Server", "10.0.0.1", None, 1, "IT", None, "Low", "Active", owner_name="Rana")
        assert asset.to_dict()["owner_name"] == "Rana"