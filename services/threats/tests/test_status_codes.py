"""HTTP status codes for the threats service.

Developed by: Abdul Rahman Habbal
"""


def test_400_for_an_id_too_large_for_the_database(client, auth):
    body = client.get("/threats/999999999999999999999999999999", headers=auth("admin")).get_json()
    assert body["code"] == 400 and body["message"] == "A number in the request is too large"


def test_400_invalid_value(client, auth, threat_body):
    threat_body["threat_value"] = "999.1.1.1"
    assert client.post("/threats", json=threat_body, headers=auth("admin")).get_json()["code"] == 400


def test_401_no_token(client):
    assert client.get("/threats").status_code == 401


def test_403_regular_user(client, auth):
    assert client.get("/threats", headers=auth("employee")).status_code == 403


def test_404_unknown_threat(client, auth):
    assert client.put("/threats/999", json={"severity": "Low"}, headers=auth("admin")).status_code == 404


def test_500_generic(client, auth, threats_module):
    threats_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/threats", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 500 and "Traceback" not in response.get_data(as_text=True)


def test_503_database_down(client, auth, database_offline):
    database_offline()
    assert client.get("/threats", headers=auth("admin")).status_code == 503
