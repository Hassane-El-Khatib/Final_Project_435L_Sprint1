"""HTTP status codes for the reports service.

Developed by: Abdul Rahman Habbal
"""


def test_400_unexpected_query(client, auth):
    assert client.get("/reports/summary?x=1", headers=auth("admin")).get_json()["code"] == 400


def test_401_no_token(client):
    assert client.get("/reports/summary").status_code == 401


def test_403_analyst(client, auth):
    assert client.get("/reports/threats", headers=auth("analyst")).status_code == 403


def test_404_unknown_report(client, auth):
    assert client.get("/reports/budget", headers=auth("admin")).status_code == 404


def test_500_generic(client, auth, reports_module):
    reports_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/reports/summary", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 500 and len(response.get_json()["error_id"]) == 12


def test_503_database_down(client, auth, database_offline):
    database_offline()
    assert client.get("/reports/summary", headers=auth("admin")).status_code == 503
