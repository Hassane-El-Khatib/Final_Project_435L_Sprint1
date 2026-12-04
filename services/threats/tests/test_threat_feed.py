"""Tests for the external threat-intelligence feed, through the threats service API.

Professional enhancements: External Threat-Intelligence Feed and Circuit Breaker Pattern.
Developed by: Abdul Rahman Habbal

The real mock provider (external/mock_threat_feed/app.py) is called in-process through its Flask
test client, so the tests exercise the actual HTTP payloads without a network.
"""

import importlib.util
from pathlib import Path

import pytest
import requests

from common.circuit_breaker import CLOSED, OPEN
from services.threats import enrichment, feed

FEED_APP = Path(__file__).resolve().parents[3] / "external" / "mock_threat_feed" / "app.py"


class FakeResponse:
    """Adapts a Flask test response to the parts of requests.Response the client uses."""

    def __init__(self, response):
        self.status_code = response.status_code
        self._response = response

    def json(self):
        data = self._response.get_json(silent=True)
        if data is None:
            raise ValueError("not JSON")
        return data


@pytest.fixture
def provider(monkeypatch):
    """Route the feed client's HTTP calls to the mock provider; return the provider module."""
    spec = importlib.util.spec_from_file_location("mock_feed_app", FEED_APP)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.state["mode"] = "normal"
    module.SLOW_SECONDS = 0
    provider_client = module.app.test_client()

    def fake_get(url, headers=None, timeout=None):
        if module.state["mode"] == "slow":
            raise requests.Timeout("simulated timeout")
        return FakeResponse(provider_client.get(url.replace(feed.FEED_URL, ""), headers=headers))

    monkeypatch.setattr(feed.requests, "get", fake_get)
    monkeypatch.setattr(feed, "FEED_API_KEY", module.API_KEY)
    feed.breaker.reset()
    yield module
    feed.breaker.reset()


@pytest.fixture(autouse=True)
def quiet(monkeypatch, audit):
    monkeypatch.setattr(enrichment, "log_event", audit)


class TestNormalisation:
    """Safe treatment of external data."""

    def test_html_scripts_and_unsafe_links_are_removed(self, client, auth, provider):
        data = client.post("/threats/2/enrich", headers=auth("analyst")).get_json()["data"]
        assert data["reputation"] == "malicious" and data["confidence"] == 92
        assert data["tags"] == ["c2", "banking-trojan", "emotet"]
        assert "<script>" not in data["summary"] and data["summary"].startswith("Command-and-control")
        assert data["references"] == ["https://intel.mockti.example/reports/emotet-c2"]
        assert data["source"] == "MockTI Labs" and data["served_from"] == "live"
        assert data["first_seen"] == "2025-11-02 10:12:00"

    @pytest.mark.parametrize("payload", [None, [], {"data": "x"}, {"data": {"labels": []}}])
    def test_malformed_payloads_are_rejected(self, payload):
        with pytest.raises(feed.FeedBadResponse):
            feed.normalise(payload)

    @pytest.mark.parametrize("score,expected", [(150, 100), (-5, 0), ("90", 0), (True, 0), (55.7, 55)])
    def test_scores_are_clamped(self, score, expected):
        assert feed.clean_score(score) == expected

    def test_unknown_verdict_maps_to_unknown(self):
        assert feed.normalise({"data": {"verdict": "WEIRD"}})["reputation"] == "unknown"

    @pytest.mark.parametrize("text,words", [
        ("Known C2 &lt;script&gt;alert(1)&lt;/script&gt; node", ["Known", "C2", "node"]),
        ("&amp;lt;img src=x onerror=alert(1)&amp;gt;Phishing kit", ["Phishing", "kit"]),
    ])
    def test_entity_encoded_markup_is_removed(self, text, words):
        cleaned = feed.clean_text(text, 300)
        assert cleaned.split() == words and "<" not in cleaned and ">" not in cleaned


class TestEnrichmentEndpoints:
    """POST /threats/<id>/enrich and GET /threats/feed/lookup."""

    def test_enrichment_is_stored_with_attribution(self, client, auth, provider, audit):
        client.post("/threats/3/enrich", headers=auth("admin"))
        stored = enrichment.enrichments.latest(3)
        assert stored["source"] == "MockTI Labs" and stored["retrieved_at"]
        assert "THREAT_ENRICHED" in audit.actions()

    def test_unknown_indicator(self, client, auth, provider, threat_body):
        threat_id = client.post("/threats", json=threat_body, headers=auth("admin")).get_json()["data"]["threat_id"]
        body = client.post(f"/threats/{threat_id}/enrich", headers=auth("analyst")).get_json()
        assert body["data"] == {"threat_id": threat_id, "found": False, "source": "MockTI Labs",
                                "served_from": "live"}

    def test_unsupported_type(self, client, auth, provider):
        assert client.post("/threats/7/enrich", headers=auth("analyst")).status_code == 400

    def test_lookup_validates_before_calling_the_feed(self, client, auth, provider):
        response = client.get("/threats/feed/lookup?threat_type=IP Address&value=not-an-ip", headers=auth("analyst"))
        assert response.status_code == 400 and provider.state["requests"] == 0

    def test_lookup_of_unstored_indicator(self, client, auth, provider):
        body = client.get("/threats/feed/lookup?threat_type=IP Address&value=192.0.2.10",
                          headers=auth("analyst")).get_json()
        assert body["data"]["reputation"] == "benign"

    def test_auditor_cannot_enrich(self, client, auth, provider):
        assert client.post("/threats/2/enrich", headers=auth("auditor")).status_code == 403

    def test_wrong_api_key_is_a_bad_gateway(self, client, auth, provider, monkeypatch):
        monkeypatch.setattr(feed, "FEED_API_KEY", "wrong")
        assert client.post("/threats/2/enrich", headers=auth("admin")).status_code == 502

    def test_html_instead_of_json_is_a_bad_gateway(self, client, auth, provider):
        provider.state["mode"] = "garbage"
        assert client.post("/threats/2/enrich", headers=auth("admin")).status_code == 502


class TestCircuitBreakerThroughTheApi:
    """Closed -> open -> fallback/503 -> half-open -> closed."""

    def test_feed_down_without_stored_data_is_503(self, client, auth, provider):
        provider.state["mode"] = "down"
        response = client.post("/threats/2/enrich", headers=auth("admin"))
        assert response.status_code == 503

    def test_timeouts_open_the_circuit_and_requests_fail_fast(self, client, auth, provider):
        provider.state["mode"] = "slow"
        for _ in range(3):
            client.get("/threats/feed/lookup?threat_type=Domain&value=secure-login-example.net", headers=auth("admin"))
        status = client.get("/threats/feed/status", headers=auth("admin")).get_json()["data"]
        assert status["state"] == OPEN and status["counters"]["failures"] == 3
        provider.state["requests"] = 0
        response = client.get("/threats/feed/lookup?threat_type=Domain&value=secure-login-example.net",
                              headers=auth("admin"))
        assert response.status_code == 503 and int(response.headers["Retry-After"]) >= 1
        assert provider.state["requests"] == 0

    def test_open_circuit_serves_the_stored_enrichment(self, client, auth, provider):
        client.post("/threats/2/enrich", headers=auth("admin"))
        provider.state["mode"] = "down"
        for _ in range(3):
            client.post("/threats/3/enrich", headers=auth("admin"))
        body = client.post("/threats/2/enrich", headers=auth("admin")).get_json()
        assert body["data"]["served_from"] == "fallback" and body["data"]["reputation"] == "malicious"

    def test_admin_can_reset_the_circuit(self, client, auth, provider):
        provider.state["mode"] = "down"
        for _ in range(3):
            client.post("/threats/3/enrich", headers=auth("admin"))
        assert client.post("/threats/feed/reset", headers=auth("analyst")).status_code == 403
        assert client.post("/threats/feed/reset", headers=auth("admin")).get_json()["data"]["state"] == CLOSED
