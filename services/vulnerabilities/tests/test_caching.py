"""Cache behaviour of the vulnerabilities endpoints.

Professional enhancement: Caching Mechanism.
Developed by: Yehia Afesh
"""


def test_hit_after_miss(client, auth):
    assert client.get("/vulnerabilities/1", headers=auth("analyst")).headers["X-Cache"] == "MISS"
    assert client.get("/vulnerabilities/1", headers=auth("auditor")).headers["X-Cache"] == "HIT"


def test_status_change_invalidates(client, auth):
    client.get("/vulnerabilities?status=Open", headers=auth("admin"))
    client.put("/vulnerabilities/1", json={"status": "Under Investigation"}, headers=auth("admin"))
    response = client.get("/vulnerabilities?status=Open", headers=auth("admin"))
    assert response.headers["X-Cache"] == "MISS" and response.get_json()["count"] == 0


def test_new_vulnerability_invalidates_search(client, auth, vuln_body):
    client.get("/vulnerabilities/search?asset_id=2", headers=auth("admin"))
    client.post("/vulnerabilities", json=vuln_body, headers=auth("admin"))
    response = client.get("/vulnerabilities/search?asset_id=2", headers=auth("admin"))
    assert response.headers["X-Cache"] == "MISS" and response.get_json()["count"] == 1


def test_stats(client, auth):
    assert client.get("/vulnerabilities/cache/stats", headers=auth("admin")).get_json()["data"]["backend"]