"""Throttling of the log search endpoint.

Professional enhancement: Rate Limiting and Throttling.
Developed by: Hassane El Khatib
"""


def test_search_is_rate_limited_per_user(client, auth):
    statuses = [client.get("/logs/search?severity=Warning", headers=auth("analyst")).status_code
                for _ in range(31)]
    assert statuses[:30] == [200] * 30 and statuses[30] == 429
    assert client.get("/logs/search?severity=Warning", headers=auth("auditor")).status_code == 200


def test_limit_headers_on_search(client, auth):
    response = client.get("/logs/search?severity=Warning", headers=auth("admin"))
    assert response.headers["X-RateLimit-Limit"] == "30"
    assert response.headers["X-RateLimit-Remaining"] == "29"
