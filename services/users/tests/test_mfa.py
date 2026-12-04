"""Tests for multi-factor authentication on the users service.

Professional enhancement: Multi-Factor Authentication.
Developed by: Hassane El Khatib
"""

import time

import pyotp
import pytest

from services.users.mfa import matching_step


def login(client, username="admin", password="Admin@1234"):
    return client.post("/users/login", json={"username": username, "password": password})


@pytest.fixture
def enrolled_admin(client, auth):
    """Enrol the seeded admin in MFA and return the TOTP secret."""
    secret = client.post("/users/mfa/setup", headers=auth("admin")).get_json()["data"]["secret"]
    response = client.post("/users/mfa/enable", json={"code": pyotp.TOTP(secret).now()}, headers=auth("admin"))
    assert response.status_code == 200
    return secret


class TestMfa:
    """Multi-factor authentication for privileged accounts."""

    def test_setup_returns_secret_and_uri(self, client, auth):
        body = client.post("/users/mfa/setup", headers=auth("admin")).get_json()
        assert body["data"]["otpauth_uri"].startswith("otpauth://totp/SIDRMS:admin")
        assert len(body["data"]["secret"]) == 32

    def test_regular_users_cannot_enrol(self, client, auth):
        assert client.post("/users/mfa/setup", headers=auth("employee")).status_code == 403

    def test_wrong_enrolment_code_keeps_mfa_off(self, client, auth):
        client.post("/users/mfa/setup", headers=auth("admin"))
        assert client.post("/users/mfa/enable", json={"code": "000000"}, headers=auth("admin")).status_code == 400
        assert client.get("/users/mfa/status", headers=auth("admin")).get_json()["data"]["mfa_enabled"] is False

    def test_login_requires_second_step_after_enrolment(self, client, enrolled_admin):
        body = login(client).get_json()
        assert body["data"]["mfa_required"] is True
        assert "token" not in body
        assert body["mfa_token"].count(".") == 2

    def test_full_mfa_login(self, client, auth):
        secret = client.post("/users/mfa/setup", headers=auth("analyst")).get_json()["data"]["secret"]
        totp = pyotp.TOTP(secret)
        previous_step = int(time.time() // 30) - 1
        client.post("/users/mfa/enable", json={"code": totp.generate_otp(previous_step)}, headers=auth("analyst"))
        pending = login(client, "analyst1", "Analyst@1234").get_json()["mfa_token"]
        response = client.post("/users/login/mfa", json={"mfa_token": pending, "code": totp.now()})
        assert response.status_code == 200
        assert response.get_json()["data"]["mfa"] is True

    def test_wrong_code_is_unauthorized(self, client, enrolled_admin, audit):
        pending = login(client).get_json()["mfa_token"]
        response = client.post("/users/login/mfa", json={"mfa_token": pending, "code": "123456"})
        assert response.status_code == 401
        assert "MFA_FAILED" in audit.actions()

    def test_code_guessing_is_limited_per_account_from_any_address(self, client, enrolled_admin):
        pending = login(client).get_json()["mfa_token"]
        statuses = [client.post("/users/login/mfa", json={"mfa_token": pending, "code": "000000"},
                                environ_base={"REMOTE_ADDR": f"192.0.2.{n}"}).status_code for n in range(6)]
        assert statuses == [401] * 5 + [429]

    def test_pending_token_cannot_call_protected_routes(self, client, enrolled_admin):
        pending = login(client).get_json()["mfa_token"]
        response = client.get("/users", headers={"Authorization": f"Bearer {pending}"})
        assert response.status_code == 401

    def test_sensitive_operation_needs_an_mfa_token(self, client, auth, enrolled_admin):
        response = client.delete("/users/8", headers=auth("admin"))
        assert response.status_code == 403
        assert "multi-factor" in response.get_json()["message"]

    def test_code_replay_is_rejected(self):
        secret = pyotp.random_base32(32)
        now = time.time()
        code = pyotp.TOTP(secret).at(now)
        step = matching_step(secret, code, now=now)
        assert step is not None
        assert matching_step(secret, code, last_used_step=step, now=now) is None

    @pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", None])
    def test_malformed_codes(self, code):
        assert matching_step(pyotp.random_base32(32), code) is None
