"""HTTP status codes for the vulnerabilities service.

Developed by: Yehia Afesh
"""


def test_400_unknown_field(client, auth):
    assert client.put("/vulnerabilities/1", json={"title": "New"}, headers=auth("admin")).status_code == 400


def test_401_missing_bearer_prefix(client, tokens):
    assert client.get("/vulnerabilities", headers={"Authorization": tokens["admin"]}).status_code == 401


def test_403_regular_user(client, auth):
    assert client.get("/vulnerabilities", headers=auth("employee")).status_code == 403


def test_404_unknown(client, auth):
    assert client.delete("/vulnerabilities/999", headers=auth("admin")).status_code == 404


def test_500_generic(client, auth, vulnerabilities_module):
    vulnerabilities_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/vulnerabilities", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 500 and "Simulated" not in response.get_data(as_text=True)


def test_503_database_down(client, auth, database_offline):
    database_offline()
    assert client.get("/vulnerabilities/1", headers=auth("admin")).status_code == 503