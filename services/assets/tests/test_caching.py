"""Tests for the response cache on the assets and vulnerabilities data.

Professional enhancement: Caching Mechanism.
Developed by: Yehia Afesh
"""

import pytest

from common.cache import LocalBackend, ResponseCache, cache


class BrokenBackend:
    """A cache backend whose server is down."""

    name = "redis"

    def get(self, key):
        raise ConnectionError("redis is down")

    def setex(self, key, ttl, value):
        raise ConnectionError("redis is down")

    def incr(self, key):
        raise ConnectionError("redis is down")


def test_first_read_misses_then_hits(client, auth):
    first = client.get("/assets/1", headers=auth("analyst"))
    second = client.get("/assets/1", headers=auth("analyst"))
    assert first.headers["X-Cache"] == "MISS" and second.headers["X-Cache"] == "HIT"
    assert first.get_json() == second.get_json()


def test_query_string_is_part_of_the_key(client, auth):
    client.get("/assets?status=Active", headers=auth("admin"))
    assert client.get("/assets?status=Inactive", headers=auth("admin")).headers["X-Cache"] == "MISS"
    assert client.get("/assets?status=Active", headers=auth("admin")).headers["X-Cache"] == "HIT"


def test_encoded_query_values_do_not_share_a_key(client, auth):
    one_value = client.get("/assets/search?name=Web%26type%3DServer", headers=auth("admin")).get_json()
    two_filters = client.get("/assets/search?name=Web&type=Server", headers=auth("admin"))
    assert two_filters.headers["X-Cache"] == "MISS"
    assert two_filters.get_json()["filters"] != one_value["filters"]


def test_update_invalidates_cached_reads(client, auth):
    client.get("/assets/2", headers=auth("admin"))
    client.put("/assets/2", json={"location": "Floor 5"}, headers=auth("admin"))
    response = client.get("/assets/2", headers=auth("admin"))
    assert response.headers["X-Cache"] == "MISS"
    assert response.get_json()["data"]["location"] == "Floor 5"


def test_authorisation_runs_before_the_cache(client, auth):
    client.get("/assets/1", headers=auth("admin"))
    assert client.get("/assets/1", headers=auth("employee")).status_code == 403
    assert client.get("/assets/1").status_code == 401


def test_errors_are_not_cached(client, auth):
    client.get("/assets/999", headers=auth("admin"))
    response = client.get("/assets/999", headers=auth("admin"))
    assert response.status_code == 404 and "X-Cache" not in response.headers
    assert cache.describe()["hits"] == 0


def test_disabled_cache_bypasses(client, auth):
    cache.enabled = False
    assert client.get("/assets/1", headers=auth("admin")).headers["X-Cache"] == "BYPASS"


def test_backend_failure_falls_back_to_the_database(client, auth):
    cache.backend = BrokenBackend()
    response = client.get("/assets/1", headers=auth("admin"))
    assert response.status_code == 200 and response.headers["X-Cache"] == "BYPASS"
    assert client.put("/assets/2", json={"location": "Floor 6"}, headers=auth("admin")).status_code == 200


def test_statistics_endpoint(client, auth):
    client.get("/assets/1", headers=auth("admin"))
    client.get("/assets/1", headers=auth("admin"))
    data = client.get("/assets/cache/stats", headers=auth("admin")).get_json()["data"]
    assert data["hits"] == 1 and data["misses"] == 1 and data["hit_ratio"] == 0.5
    assert client.get("/assets/cache/stats", headers=auth("analyst")).status_code == 403


def test_entries_expire_after_ttl():
    now = [100.0]
    backend = LocalBackend(clock=lambda: now[0])
    backend.setex("k", 60, b"v")
    assert backend.get("k") == b"v"
    now[0] = 161.0
    assert backend.get("k") is None


def test_two_instances_sharing_a_backend_see_each_others_invalidations():
    shared = LocalBackend()
    first, second = ResponseCache(shared, ttl=60, enabled=True), ResponseCache(shared, ttl=60, enabled=True)
    assert first.version("assets") == 0
    second.invalidate("assets")
    assert first.version("assets") == 1


@pytest.mark.parametrize("path", ["/assets", "/assets/search?name=srv"])
def test_list_endpoints_are_cached(client, auth, path):
    client.get(path, headers=auth("admin"))
    assert client.get(path, headers=auth("admin")).headers["X-Cache"] == "HIT"