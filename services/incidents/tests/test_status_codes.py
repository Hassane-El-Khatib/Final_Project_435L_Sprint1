"""HTTP status codes for the incidents service.

Developed by: Yehia Afesh
"""


def test_400_empty_body(client, auth):
    assert client.post("/incidents", json={}, headers=auth("employee")).get_json()["code"] == 400


def test_401_bad_token(client):
    assert client.get("/incidents", headers={"Authorization": "Bearer abc.def.ghi"}).status_code == 401


def test_403_auditor_cannot_assign(client, auth):
    assert client.put("/incidents/1/assign", json={"analyst_id": 2}, headers=auth("auditor")).status_code == 403


def test_404_unknown_incident(client, auth):
    assert client.put("/incidents/77/status", json={"status": "Mitigated"}, headers=auth("admin")).status_code == 404


def test_500_generic(client, auth, incidents_module):
    incidents_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/incidents/1", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 500 and response.get_json()["error"] == "Internal Server Error"


def test_503_database_down(client, auth, database_offline):
    database_offline()
    assert client.get("/incidents/1", headers=auth("admin")).status_code == 503