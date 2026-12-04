"""Tests for the optimised exact-indicator search of GET /threats/search.

Developed by: Abdul Rahman Habbal
"""


class TestExactIndicatorSearch:
    """The optimised exact-match path of GET /threats/search."""

    def test_complete_ip_matches_exactly(self, client, auth, threat_body):
        threat_body["threat_value"] = "203.0.113.7"
        client.post("/threats", json=threat_body, headers=auth("admin"))
        body = client.get("/threats/search?threat_type=IP Address&threat_value=203.0.113.7",
                          headers=auth("analyst")).get_json()
        assert [t["threat_value"] for t in body["data"]] == ["203.0.113.7"]

    def test_partial_value_still_uses_like(self, client, auth):
        body = client.get("/threats/search?threat_type=IP Address&threat_value=203.0.113",
                          headers=auth("analyst")).get_json()
        assert body["count"] == 1

    def test_exact_domain_is_normalised_before_matching(self, client, auth):
        body = client.get("/threats/search?threat_type=Domain&threat_value=SECURE-LOGIN-EXAMPLE.NET",
                          headers=auth("analyst")).get_json()
        assert [t["threat_id"] for t in body["data"]] == [3]
