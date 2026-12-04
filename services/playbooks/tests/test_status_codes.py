"""HTTP status codes for the playbooks service.

Developed by: Abdul Rahman Habbal
"""


def test_400_empty_update(client, auth):
    assert client.put("/actions/2/status", json={"note": "x"}, headers=auth("admin")).get_json()["code"] == 400


def test_401_no_token(client):
    assert client.get("/playbooks").status_code == 401


def test_403_regular_user(client, auth):
    assert client.get("/playbooks/1", headers=auth("employee")).status_code == 403


def test_404_unknown_playbook(client, auth):
    assert client.get("/playbooks/404", headers=auth("admin")).status_code == 404


def test_500_generic(client, auth, playbooks_module):
    playbooks_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/playbooks", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 500 and response.get_json()["status"] == "error"


def test_503_database_down(client, auth, database_offline):
    database_offline()
    assert client.get("/playbooks", headers=auth("admin")).status_code == 503
