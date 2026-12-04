"""Saved investigations: analysts bookmark incidents, assets, vulnerabilities and threat indicators.

Professional enhancement: Saved Investigations / Favorites.
Developed by: Yehia Afesh

Rules
- Security Administrators, Security Analysts and Auditors can save items; Regular Users cannot.
- A saved list is private: only its owner sees and removes it. An administrator may read another
  user's list (GET /saved-items?user_id=...) for oversight but cannot change it.
- You can only save what you are allowed to open: an analyst can save an incident only if it is
  assigned to them, as in GET /incidents/<id>.
- The same record cannot be saved twice by the same user (409), and each user keeps at most 100 items.
- The summary shown with a bookmark follows the same rule when it is read: if the incident was reassigned
  since it was saved, the analyst sees "available": false instead of its title, severity and status.
"""

from flask import Blueprint, g, request

from common.auth import deny, require_roles
from common.base_repository import BaseRepository
from common.clients import log_event
from common.constants import ADMIN, ANALYST, AUDITOR
from common.db import Database
from common.errors import NotFoundError, ValidationError
from common.responses import success
from common.validators import Validator

blueprint = Blueprint("saved_items", __name__)

ITEM_TYPES = ["incident", "asset", "vulnerability", "threat"]
MAX_ITEMS_PER_USER = 100
SUMMARY_SQL = {
    "incident": "SELECT title AS label, severity, status, assigned_analyst_id FROM incidents WHERE incident_id = ?",
    "asset": "SELECT asset_name AS label, criticality AS severity, status FROM assets WHERE asset_id = ?",
    "vulnerability": "SELECT cve_id || ' - ' || title AS label, severity, status FROM vulnerabilities "
                     "WHERE vulnerability_id = ?",
    "threat": "SELECT threat_type || ': ' || threat_value AS label, severity, NULL AS status FROM threats "
              "WHERE threat_id = ?",
}


class SavedItem:
    """One bookmark of one user."""

    def __init__(self, saved_id, user_id, item_type, item_id, note=None, created_at=None):
        self.saved_id = saved_id
        self.user_id = user_id
        self.item_type = item_type
        self.item_id = item_id
        self.note = note
        self.created_at = created_at

    @classmethod
    def from_row(cls, row):
        """Build a SavedItem from a database row."""
        return cls(**{key: row[key] for key in row.keys()})

    def to_dict(self, summary=None):
        """Return the bookmark with a live summary of the saved record."""
        return {"saved_id": self.saved_id, "user_id": self.user_id, "item_type": self.item_type,
                "item_id": self.item_id, "note": self.note, "created_at": self.created_at,
                "item": summary if summary is not None else {"available": False}}


class SavedItemRepository(BaseRepository):
    """Queries on the saved_items table and summaries of the saved records."""

    table = "saved_items"
    id_column = "saved_id"
    columns = ("user_id", "item_type", "item_id", "note")
    model = SavedItem
    duplicate_message = "This item is already in your saved list"

    def for_user(self, user_id, item_type=None):
        """Return a user's bookmarks, newest first, optionally of one type."""
        exact = {"user_id": user_id}
        if item_type:
            exact["item_type"] = item_type
        return self.search(exact=exact, order_by="created_at DESC, saved_id DESC")

    def count_for_user(self, user_id):
        """Return how many items the user saved."""
        return self.fetch_value("SELECT COUNT(*) FROM saved_items WHERE user_id = ?", (user_id,))

    def summaries(self, items, viewer):
        """Return {saved_id: summary or None} for the records behind the bookmarks (one connection).

        An analyst only gets the summary of an incident that is still assigned to them.
        """
        result = {}
        with Database.session() as connection:
            for item in items:
                row = connection.execute(SUMMARY_SQL[item.item_type], (item.item_id,)).fetchone()
                if row is None:
                    result[item.saved_id] = None
                elif (item.item_type == "incident" and viewer["role"] == ANALYST
                      and row["assigned_analyst_id"] != viewer["user_id"]):
                    result[item.saved_id] = {"available": False, "reason": "This incident is no longer assigned to you"}
                else:
                    result[item.saved_id] = {"available": True, "label": row["label"], "severity": row["severity"],
                                             "status": row["status"]}
        return result

    def record(self, item_type, item_id):
        """Return the saved record's summary row, or None if it does not exist."""
        with Database.session() as connection:
            return connection.execute(SUMMARY_SQL[item_type], (item_id,)).fetchone()


saved = SavedItemRepository()


def find_owned_or_404(saved_id, allow_admin_read=False):
    """Return the bookmark if the caller owns it (or is an administrator reading it)."""
    item = saved.get_by_id(saved_id)
    if item is None:
        raise NotFoundError(f"Saved item {saved_id} not found")
    if item.user_id != g.user["user_id"] and not (allow_admin_read and g.user["role"] == ADMIN):
        deny("Saved items are private to the user who saved them")
    return item


def present(items):
    """Return the bookmarks as dictionaries with live summaries."""
    summaries = saved.summaries(items, g.user)
    return [item.to_dict(summaries[item.saved_id]) for item in items]


@blueprint.route("/saved-items", methods=["POST"])
@require_roles(ADMIN, ANALYST, AUDITOR)
def save_item():
    """Save an incident, asset, vulnerability or threat indicator for later review.

    Body: item_type, item_id, optional note (up to 500 characters).
    Developed by: Yehia Afesh
    """
    data = Validator.body()
    Validator.require(data, ["item_type", "item_id"])
    Validator.only_fields(data, ["item_type", "item_id", "note"])
    item_type = Validator.enum(data["item_type"], ITEM_TYPES, "item_type")
    item_id = Validator.integer(data["item_id"], "item_id", 1)
    note = Validator.text(data["note"], "note", 1, 500) if data.get("note") is not None else None

    record = saved.record(item_type, item_id)
    if record is None:
        raise NotFoundError(f"{item_type.capitalize()} {item_id} not found")
    if item_type == "incident" and g.user["role"] == ANALYST and record["assigned_analyst_id"] != g.user["user_id"]:
        deny(f"Incident {item_id} is not assigned to you, so you cannot save it")
    if saved.count_for_user(g.user["user_id"]) >= MAX_ITEMS_PER_USER:
        raise ValidationError(f"You can keep at most {MAX_ITEMS_PER_USER} saved items; remove some first")

    saved_id = saved.insert({"user_id": g.user["user_id"], "item_type": item_type, "item_id": item_id, "note": note})
    log_event(g.user["user_id"], "SAVED_ITEM_ADDED", f"{item_type} {item_id} saved (saved item {saved_id})",
              "Information", "incidents")
    return success(present([saved.get_by_id(saved_id)])[0], "Item saved", 201)


@blueprint.route("/saved-items", methods=["GET"])
@require_roles(ADMIN, ANALYST, AUDITOR)
def list_saved_items():
    """List the caller's saved items (newest first). Optional: item_type; administrators may pass user_id.

    Developed by: Yehia Afesh
    """
    Validator.only_query(["item_type", "user_id"])
    user_id = g.user["user_id"]
    if "user_id" in request.args:
        user_id = Validator.query_integer(request.args["user_id"], "user_id", 1)
        if user_id != g.user["user_id"] and g.user["role"] != ADMIN:
            deny("Only administrators can view another user's saved items")
    item_type = None
    if "item_type" in request.args:
        item_type = Validator.enum(request.args["item_type"], ITEM_TYPES, "item_type")
    result = present(saved.for_user(user_id, item_type))
    message = "Saved items retrieved successfully" if result else "No saved items"
    return success(result, message, user_id=user_id)


@blueprint.route("/saved-items/<int:saved_id>", methods=["GET"])
@require_roles(ADMIN, ANALYST, AUDITOR)
def get_saved_item(saved_id):
    """Show one saved item with the current state of the saved record.

    Developed by: Yehia Afesh
    """
    return success(present([find_owned_or_404(saved_id, allow_admin_read=True)])[0], "Saved item retrieved")


@blueprint.route("/saved-items/<int:saved_id>", methods=["DELETE"])
@require_roles(ADMIN, ANALYST, AUDITOR)
def remove_saved_item(saved_id):
    """Remove one of your saved items.

    Developed by: Yehia Afesh
    """
    item = find_owned_or_404(saved_id)
    saved.delete(saved_id)
    log_event(g.user["user_id"], "SAVED_ITEM_REMOVED", f"{item.item_type} {item.item_id} removed from saved items",
              "Information", "incidents")
    return success(message=f"Saved item {saved_id} removed")