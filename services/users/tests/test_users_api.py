"""API tests for the Users and Identity Management Service.

Developed by: Hassane El Khatib
"""

import pytest


class TestRegistration:
    """POST /users/register."""

    def test_regular_user_can_self_register(self, client, new_user, audit):
        response = client.post("/users/register", json=new_user)
        assert response.status_code == 201
        body = response.get_json()
        assert body["data"]["username"] == "test_person"
        assert body["data"]["role"] == "Regular User"
        assert "password_hash" not in body["data"]
        assert "USER_CREATED" in audit.actions()

    def test_admin_can_create_an_analyst(self, client, new_user, auth):
        new_user["role"] = "Security Analyst"
        response = client.post("/users/register", json=new_user, headers=auth("admin"))
        assert response.status_code == 201
        assert response.get_json()["data"]["role"] == "Security Analyst"

    @pytest.mark.parametrize("role", ["Security Administrator", "Security Analyst", "Auditor"])
    def test_anonymous_cannot_create_privileged_accounts(self, client, new_user, role):
        new_user["role"] = role
        response = client.post("/users/register", json=new_user)
        assert response.status_code == 403

    def test_duplicate_username_is_a_conflict(self, client, new_user):
        new_user["username"] = "admin"
        response = client.post("/users/register", json=new_user)
        assert response.status_code == 409
        assert "already taken" in response.get_json()["message"]

    def test_duplicate_email_is_a_conflict(self, client, new_user):
        new_user["email"] = "ADMIN@sidrms.com"
        assert client.post("/users/register", json=new_user).status_code == 409

    def test_missing_fields_are_listed(self, client):
        response = client.post("/users/register", json={"username": "abc"})
        body = response.get_json()
        assert response.status_code == 400
        assert body["code"] == 400 and body["error"] == "Bad Request"
        assert "password is required" in body["errors"]

    @pytest.mark.parametrize("password", ["short1!", "alllowercase1!", "ALLUPPERCASE1!", "NoDigits!!", "NoSpecial123"])
    def test_weak_passwords_are_rejected(self, client, new_user, password):
        new_user["password"] = password
        response = client.post("/users/register", json=new_user)
        assert response.status_code == 400
        assert response.get_json()["message"].startswith("Password does not meet requirements")

    @pytest.mark.parametrize("email", ["no-at-sign.com", "a@b", "spaces in@mail.com"])
    def test_invalid_email_is_rejected(self, client, new_user, email):
        new_user["email"] = email
        assert client.post("/users/register", json=new_user).status_code == 400

    def test_malformed_json_is_rejected(self, client):
        response = client.post("/users/register", data="{not json", content_type="application/json")
        assert response.status_code == 400
        assert response.get_json()["message"] == "Malformed JSON body"

    def test_username_boundary_lengths(self, client, new_user):
        new_user["username"] = "ab"
        assert client.post("/users/register", json=new_user).status_code == 400
        new_user["username"] = "a" * 30
        assert client.post("/users/register", json=new_user).status_code == 201


class TestLogin:
    """POST /users/login."""

    def test_valid_credentials_return_a_token(self, client, audit):
        response = client.post("/users/login", json={"username": "admin", "password": "Admin@1234"})
        body = response.get_json()
        assert response.status_code == 200
        assert body["token"].count(".") == 2
        assert body["data"]["role"] == "Security Administrator"
        assert "LOGIN_SUCCESS" in audit.actions()

    def test_login_with_email(self, client):
        response = client.post("/users/login", json={"email": "analyst1@sidrms.com", "password": "Analyst@1234"})
        assert response.status_code == 200

    def test_wrong_password_is_unauthorized(self, client, audit):
        response = client.post("/users/login", json={"username": "admin", "password": "Wrong@1234"})
        assert response.status_code == 401
        assert response.get_json()["message"] == "Invalid username or password"
        assert "LOGIN_FAILED" in audit.actions()

    def test_unknown_user_gets_the_same_message(self, client):
        response = client.post("/users/login", json={"username": "ghost", "password": "Admin@1234"})
        assert response.status_code == 401
        assert response.get_json()["message"] == "Invalid username or password"

    @pytest.mark.parametrize("username,status", [("suspended1", "Suspended"), ("inactive1", "Inactive")])
    def test_disabled_accounts_are_forbidden(self, client, username, status):
        response = client.post("/users/login", json={"username": username, "password": "Employee@1234"})
        assert response.status_code == 403
        assert status in response.get_json()["message"]

    def test_missing_password(self, client):
        assert client.post("/users/login", json={"username": "admin"}).status_code == 400


class TestUpdateUser:
    """PUT /users/<id>."""

    def test_regular_user_updates_own_department(self, client, auth):
        response = client.put("/users/4", json={"department": "Payroll"}, headers=auth("employee"))
        assert response.status_code == 200
        assert response.get_json()["data"]["department"] == "Payroll"

    def test_regular_user_cannot_update_someone_else(self, client, auth):
        assert client.put("/users/5", json={"department": "Payroll"}, headers=auth("employee")).status_code == 403

    def test_regular_user_cannot_change_own_role(self, client, auth):
        response = client.put("/users/4", json={"role": "Security Administrator"}, headers=auth("employee"))
        assert response.status_code == 400

    def test_admin_changes_role_and_user_is_notified(self, client, auth, users_module):
        response = client.put("/users/4", json={"role": "Auditor"}, headers=auth("admin"))
        assert response.status_code == 200
        assert response.get_json()["data"]["role"] == "Auditor"
        assert len(users_module.stubs["notify"].calls) == 1

    def test_admin_cannot_change_own_role(self, client, auth):
        assert client.put("/users/1", json={"role": "Auditor"}, headers=auth("admin")).status_code == 400

    def test_unknown_user_is_not_found(self, client, auth):
        assert client.put("/users/999", json={"department": "IT"}, headers=auth("admin")).status_code == 404

    def test_same_values_make_no_change(self, client, auth):
        response = client.put("/users/4", json={"department": "Human Resources"}, headers=auth("employee"))
        assert response.get_json()["message"] == "No changes were made"

    def test_analyst_role_is_not_allowed(self, client, auth):
        assert client.put("/users/2", json={"department": "IT"}, headers=auth("analyst")).status_code == 403


class TestDeleteAndRetrieve:
    """DELETE /users/<id>, GET /users and GET /users/<username>."""

    def test_admin_deletes_a_user(self, client, auth):
        assert client.delete("/users/8", headers=auth("admin")).status_code == 200
        assert client.get("/users/inactive1", headers=auth("admin")).status_code == 404

    def test_admin_cannot_delete_themselves(self, client, auth):
        assert client.delete("/users/1", headers=auth("admin")).status_code == 400

    def test_referenced_user_cannot_be_deleted(self, client, auth):
        assert client.delete("/users/2", headers=auth("admin")).status_code == 409

    def test_auditor_lists_every_user_without_hashes(self, client, auth):
        body = client.get("/users", headers=auth("auditor")).get_json()
        assert body["count"] == 8
        assert all("password_hash" not in user for user in body["data"])

    def test_filter_by_role(self, client, auth):
        body = client.get("/users?role=Security Analyst", headers=auth("admin")).get_json()
        assert {user["username"] for user in body["data"]} == {"analyst1", "analyst2"}

    def test_unknown_query_parameter(self, client, auth):
        assert client.get("/users?colour=red", headers=auth("admin")).status_code == 400

    def test_analyst_cannot_list_users(self, client, auth):
        assert client.get("/users", headers=auth("analyst")).status_code == 403

    def test_regular_user_sees_only_themselves(self, client, auth):
        assert client.get("/users/employee1", headers=auth("employee")).status_code == 200
        assert client.get("/users/employee2", headers=auth("employee")).status_code == 403

    def test_internal_lookup_with_service_key(self, client):
        from common.config import SERVICE_KEY

        response = client.get("/internal/users/2", headers={"X-Service-Key": SERVICE_KEY})
        assert response.status_code == 200
        assert response.get_json()["data"] == {"user_id": 2, "username": "analyst1", "full_name": "Omar Saleh",
                                               "role": "Security Analyst", "account_status": "Active"}
