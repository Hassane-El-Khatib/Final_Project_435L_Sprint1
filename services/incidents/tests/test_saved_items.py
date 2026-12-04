"""Tests for saved investigations (bookmarks).

Professional enhancement: Saved Investigations / Favorites.
Developed by: Yehia Afesh
"""

import pytest

from services.incidents import saved_items


@pytest.fixture(autouse=True)
def quiet_audit(monkeypatch, audit):
    monkeypatch.setattr(saved_items, "log_event", audit)


def save(client, auth, role="analyst", **body):
    return client.post("/saved-items", json=body, headers=auth(role))


def test_analyst_saves_and_lists_items_with_live_summaries(client, auth, audit):
    assert save(client, auth, item_type="incident", item_id=2, note="Check VPN logs").status_code == 201
    assert save(client, auth, item_type="vulnerability", item_id=4).status_code == 201
    body = client.get("/saved-items", headers=auth("analyst")).get_json()
    assert body["count"] == 2
    assert body["data"][1]["item"] == {"available": True, "label": "Unknown login to finance database",
                                       "severity": "High", "status": "Under Investigation"}
    assert "SAVED_ITEM_ADDED" in audit.actions()


def test_filter_by_type(client, auth):
    save(client, auth, item_type="asset", item_id=1)
    save(client, auth, item_type="threat", item_id=2)
    body = client.get("/saved-items?item_type=threat", headers=auth("analyst")).get_json()
    assert [item["item_id"] for item in body["data"]] == [2]


def test_duplicates_are_refused(client, auth):
    save(client, auth, item_type="asset", item_id=1)
    assert save(client, auth, item_type="asset", item_id=1).status_code == 409


def test_missing_record(client, auth):
    response = save(client, auth, item_type="threat", item_id=999)
    assert response.status_code == 404 and response.get_json()["message"] == "Threat 999 not found"


@pytest.mark.parametrize("body", [{"item_type": "report", "item_id": 1}, {"item_type": "asset", "item_id": "1"},
                                  {"item_type": "asset", "item_id": 0}, {"item_type": "asset"},
                                  {"item_type": "asset", "item_id": 1, "note": "x" * 501}])
def test_invalid_bodies(client, auth, body):
    assert client.post("/saved-items", json=body, headers=auth("admin")).status_code == 400


def test_analyst_cannot_save_an_incident_assigned_to_someone_else(client, auth):
    assert save(client, auth, item_type="incident", item_id=3).status_code == 403


def test_regular_users_cannot_save(client, auth):
    assert save(client, auth, "employee", item_type="incident", item_id=1).status_code == 403


def test_lists_are_private_but_admins_can_review(client, auth):
    saved_id = save(client, auth, item_type="asset", item_id=1).get_json()["data"]["saved_id"]
    assert client.get(f"/saved-items/{saved_id}", headers=auth("analyst2")).status_code == 403
    assert client.get("/saved-items?user_id=2", headers=auth("auditor")).status_code == 403
    assert client.get("/saved-items?user_id=2", headers=auth("admin")).get_json()["count"] == 1
    assert client.get(f"/saved-items/{saved_id}", headers=auth("admin")).status_code == 200


def test_only_the_owner_removes(client, auth):
    saved_id = save(client, auth, item_type="asset", item_id=1).get_json()["data"]["saved_id"]
    assert client.delete(f"/saved-items/{saved_id}", headers=auth("admin")).status_code == 403
    assert client.delete(f"/saved-items/{saved_id}", headers=auth("analyst")).status_code == 200
    assert client.delete(f"/saved-items/{saved_id}", headers=auth("analyst")).status_code == 404


def test_deleted_record_shows_as_unavailable(client, auth):
    save(client, auth, "admin", item_type="vulnerability", item_id=5)
    client.delete("/saved-items/0", headers=auth("admin"))
    from common.db import Database

    with Database.session() as connection:
        connection.execute("DELETE FROM vulnerabilities WHERE vulnerability_id = 5")
    item = client.get("/saved-items", headers=auth("admin")).get_json()["data"][0]
    assert item["item"] == {"available": False}


def test_reassigned_incident_is_hidden_from_the_analyst_who_saved_it(client, auth):
    save(client, auth, item_type="incident", item_id=2)
    from common.db import Database

    with Database.session() as connection:
        connection.execute("UPDATE incidents SET assigned_analyst_id = 3 WHERE incident_id = 2")
    item = client.get("/saved-items", headers=auth("analyst")).get_json()["data"][0]
    assert item["item"] == {"available": False, "reason": "This incident is no longer assigned to you"}
    admin_view = client.get("/saved-items?user_id=2", headers=auth("admin")).get_json()["data"][0]
    assert admin_view["item"]["available"] is True and admin_view["item"]["label"]


def test_limit_per_user(client, auth, monkeypatch):
    monkeypatch.setattr(saved_items, "MAX_ITEMS_PER_USER", 1)
    save(client, auth, item_type="asset", item_id=1)
    response = save(client, auth, item_type="asset", item_id=2)
    assert response.status_code == 400 and "at most 1" in response.get_json()["message"]