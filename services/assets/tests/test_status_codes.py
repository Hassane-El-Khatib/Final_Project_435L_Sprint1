"""HTTP status codes for the assets service.

Developed by: Yehia Afesh
"""


def test_400_for_an_id_too_large_for_the_database(client, auth):
    body = client.get("/assets/999999999999999999999999999999", headers=auth("admin")).get_json()
    assert body["code"] == 400 and body["message"] == "A number in the request is too large"


def test_400_missing_fields(client, auth):
    body = client.post("/assets", json={"asset_name": "X-1"}, headers=auth("admin")).get_json()
    assert body["code"] == 400 and len(body["errors"]) == 5


def test_401_no_token(client):
    assert client.get("/assets/1").status_code == 401


def test_403_regular_user(client, auth):
    assert client.get("/assets/1", headers=auth("employee")).status_code == 403


def test_404_unknown_asset(client, auth):
    assert client.get("/assets/4040", headers=auth("admin")).get_json()["message"] == "Asset 4040 not found"


def test_500_generic(client, auth, assets_module):
    assets_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/assets", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 500 and "error_id" in response.get_json()


def test_503_database_down(client, auth, database_offline):
    database_offline()
    assert client.get("/assets", headers=auth("admin")).status_code == 503
