"""HTTP status codes for the logs service.

Developed by: Hassane El Khatib
"""


def test_400_malformed_body(client, auth):
    response = client.post("/logs", data="[1,", content_type="application/json", headers=auth("admin"))
    assert response.status_code == 400 and response.get_json()["error"] == "Bad Request"


def test_401_missing_and_bad_token(client):
    assert client.get("/logs").status_code == 401
    assert client.get("/logs", headers={"Authorization": "Bearer not-a-token"}).status_code == 401


def test_403_regular_user(client, auth):
    assert client.get("/logs/user/4", headers=auth("employee")).get_json()["code"] == 403


def test_404_unknown_log(client, auth):
    body = client.get("/logs/424242", headers=auth("admin")).get_json()
    assert body["code"] == 404 and body["message"] == "Log 424242 not found"


def test_500_generic_message(client, auth, logs_module):
    logs_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/logs", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    body = response.get_json()
    assert response.status_code == 500
    assert body["message"].startswith("Internal server error") and "error_id" in body
    assert "Simulated" not in response.get_data(as_text=True)


def test_503_database_unavailable(client, auth, database_offline):
    database_offline()
    response = client.get("/logs", headers=auth("admin"))
    assert response.status_code == 503 and response.headers["Retry-After"] == "30"
