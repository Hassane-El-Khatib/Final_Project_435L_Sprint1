"""Repeatable profiling workload for the Incident Management Service.

Developed by: Yehia Afesh

Data set: 10,000 generated incidents on the seed assets with 40,000 investigation notes.
Workload: the administrator's and auditor's incident lists (all, by status, by severity),
opening single incidents with their notes, and an analyst adding a note.
"""

import os
import random

from common.base_repository import BaseRepository
from services.incidents.models import Incident
from services.incidents.repository import IncidentRepository, NoteRepository
from tools import profiling

os.environ.setdefault("CACHE_ENABLED", "false")

SERVICE = "incidents"
REPEAT = 10
SEVERITIES = ["Low", "Medium", "High", "Critical"]
CATEGORIES = ["Malware", "Unauthorized Access", "Phishing", "Data Leakage", "Account Compromise", "Other"]
STATUSES = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]


def seed(connection):
    """Insert 10,000 incidents and 40,000 notes."""
    connection.executemany(
        "INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, "
        "assigned_analyst_id, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [(f"Generated incident {n}", "Profiling workload incident description", random.choice(CATEGORIES),
          random.choice(SEVERITIES), random.choice([4, 5]), random.randint(1, 8), random.choice([2, 3]),
          random.choice(STATUSES)) for n in range(10000)])
    connection.executemany(
        "INSERT INTO investigation_notes (incident_id, analyst_id, content) VALUES (?, ?, ?)",
        [(random.randint(5, 10004), random.choice([2, 3]), "Profiling workload note") for _ in range(40000)])


def workload():
    """The requests sent on every pass."""
    return [
        ("list all incidents", "GET", "/incidents", "admin", None),
        ("list open incidents", "GET", "/incidents?status=Open", "auditor", None),
        ("list critical incidents", "GET", "/incidents?severity=Critical", "admin", None),
        ("open incident with notes", "GET", "/incidents/2", "analyst", None),
        ("open generated incident", "GET", "/incidents/5000", "admin", None),
        ("add investigation note", "POST", "/incidents/2/notes", "analyst", {"content": "Workload note entry"}),
    ]


LINE_TARGETS = [(IncidentRepository, "list_incidents"), (IncidentRepository, "list_summaries"),
                (IncidentRepository, "get_details"),
                (NoteRepository, "for_incident"), (BaseRepository, "fetch_all"), (Incident, "to_dict")]
MEMORY_TARGETS = [(IncidentRepository, "list_incidents"), (IncidentRepository, "list_summaries")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])