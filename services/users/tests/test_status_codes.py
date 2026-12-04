"""HTTP status codes and error-body consistency for the users service.

Developed by: Hassane El Khatib
"""

from datetime import datetime, timedelta, timezone

import jwt

from common.config import JWT_SECRET


def assert_error(response, code):
    """Every error has the same JSON shape."""
    body = response.get_json()
    assert response.status_code == code
    assert body["status"] == "error"
    assert body["code"] == code
    assert body["message"]
    assert body["path"] == response.request.path
    return body


def test_400_invalid_input(client):
    assert_error(client.post("/users/login", json={}), 400)


def test_400_for_an_id_too_large_for_the_database(client, auth):
    body = client.get("/internal/users/999999999999999999999999999999", headers=auth("admin")).get_json()
    assert body["code"] == 400 and body["message"] == "A number in the request is too large"


def test_401_without_token(client):
    body = assert_error(client.get("/users"), 401)
    assert body["message"] == "Authentication required"


def test_401_with_expired_token(client):
    expired = jwt.encode({"user_id": 1, "username": "admin", "role": "Security Administrator",
                          "exp": datetime.now(timezone.utc) - timedelta(minutes=1)}, JWT_SECRET, algorithm="HS256")
    body = assert_error(client.get("/users", headers={"Authorization": f"Bearer {expired}"}), 401)
    assert "expired" in body["message"]


def test_401_with_tampered_token(client, tokens):
    tampered = tokens["employee"][:-4] + "abcd"
    assert_error(client.get("/users/employee1", headers={"Authorization": f"Bearer {tampered}"}), 401)


def test_403_wrong_role(client, auth):
    assert_error(client.delete("/users/5", headers=auth("auditor")), 403)


def test_404_missing_record_and_unknown_route(client, auth):
    assert_error(client.get("/users/nobody", headers=auth("admin")), 404)
    assert_error(client.get("/no/such/route"), 404)


def test_405_wrong_method(client):
    assert_error(client.patch("/users/login"), 405)


def test_500_hides_internal_details(client, users_module, auth):
    users_module.app.config["FAULT_INJECTION"] = True
    response = client.get("/users", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    body = assert_error(response, 500)
    assert len(body["error_id"]) == 12
    text = response.get_data(as_text=True)
    assert "Traceback" not in text and "DB_PATH" not in text and ".db" not in text


def test_fault_header_is_ignored_when_injection_is_off(client, auth):
    response = client.get("/users", headers=dict(auth("admin"), **{"X-Fault-Injection": "500"}))
    assert response.status_code == 200


def test_503_when_database_is_unavailable(client, auth, database_offline):
    database_offline()
    body = assert_error(client.get("/users", headers=auth("admin")), 503)
    assert body["message"] == "Database is temporarily unavailable, please retry later"


def test_503_carries_retry_after(client, database_offline):
    database_offline()
    response = client.post("/users/login", json={"username": "admin", "password": "Admin@1234"})
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "30"


def test_every_response_reports_its_duration(client):
    assert float(client.get("/health").headers["X-Response-Time-ms"]) >= 0
