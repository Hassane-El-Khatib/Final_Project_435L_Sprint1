"""Tests for login throttling on the users service.

Professional enhancement: Rate Limiting and Throttling.
Developed by: Hassane El Khatib
"""

import pytest

from common.rate_limit import SlidingWindowLimiter, parse_limit


def login(client, username="admin", password="Admin@1234"):
    return client.post("/users/login", json={"username": username, "password": password})


class TestRateLimiting:
    """Login throttling."""

    def test_sixth_login_in_a_minute_is_refused(self, client, audit):
        statuses = [login(client, password="Wrong@1234").status_code for _ in range(6)]
        assert statuses == [401] * 5 + [429]
        assert "RATE_LIMITED" in audit.actions()

    def test_refusal_has_retry_after_and_limit_headers(self, client):
        for _ in range(5):
            login(client)
        response = login(client)
        assert response.status_code == 429
        assert int(response.headers["Retry-After"]) >= 1
        assert response.headers["X-RateLimit-Limit"] == "5"
        assert response.headers["X-RateLimit-Remaining"] == "0"

    def test_successful_responses_report_remaining_quota(self, client):
        assert login(client).headers["X-RateLimit-Remaining"] == "4"

    def test_limit_is_per_account(self, client):
        for _ in range(5):
            login(client, password="Wrong@1234")
        assert login(client, password="Wrong@1234").status_code == 429
        assert login(client, "analyst1", "Analyst@1234").status_code == 200

    def test_made_up_forwarded_for_header_does_not_reset_the_limit(self, client):
        statuses = [client.post("/users/login", json={"username": "admin", "password": "Wrong@1234"},
                                headers={"X-Forwarded-For": f"10.0.0.{n}"}).status_code for n in range(6)]
        assert statuses == [401] * 5 + [429]

    def test_forwarded_for_is_used_only_behind_a_trusted_proxy(self, client, monkeypatch):
        monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
        for _ in range(5):
            login(client, password="Wrong@1234")
        assert login(client, password="Wrong@1234").status_code == 429
        other_client = client.post("/users/login", json={"username": "admin", "password": "Wrong@1234"},
                                   headers={"X-Forwarded-For": "203.0.113.9"})
        assert other_client.status_code == 401

    def test_username_and_email_share_one_counter(self, client):
        for n in range(5):
            body = {"username": "admin"} if n % 2 else {"email": "ADMIN@sidrms.com"}
            client.post("/users/login", json=dict(body, password="Wrong@1234"))
        assert login(client, password="Wrong@1234").status_code == 429

    def test_old_keys_are_forgotten(self):
        now = [0.0]
        limiter = SlidingWindowLimiter(5, 10, clock=lambda: now[0])
        limiter.SWEEP_EVERY = 3
        limiter.hit("a")
        limiter.hit("b")
        now[0] = 20.0
        limiter.hit("c")
        assert list(limiter.hits) == ["c"]

    def test_window_slides(self):
        now = [0.0]
        limiter = SlidingWindowLimiter(2, 10, clock=lambda: now[0])
        assert limiter.hit("a")[0] and limiter.hit("a")[0]
        assert limiter.hit("a") == (False, 0, 10)
        assert limiter.hit("b")[0]
        now[0] = 10.5
        assert limiter.hit("a")[0]

    @pytest.mark.parametrize("text", ["5", "0/60", "5/0", "five/60", None])
    def test_invalid_limit_configuration(self, text):
        with pytest.raises(ValueError):
            parse_limit(text)

    def test_limits_are_configurable(self):
        assert parse_limit("100/3600") == (100, 3600.0)
