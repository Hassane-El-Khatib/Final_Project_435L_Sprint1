"""Repeatable profiling workload for the Security Audit Logging Service.

Developed by: Hassane El Khatib

Data set: 30,000 audit records spread over the last 90 days (8 users, 10 actions, 4 severities).
Workload: the searches an auditor runs during an investigation - one day, one week, one user,
one action within a date range - plus the newest-100 listing and a single record lookup.
"""

import random

from common.base_repository import BaseRepository
from services.logs.models import Log
from services.logs.repository import LogRepository
from tools import profiling

SERVICE = "logs"
REPEAT = 20
ACTIONS = ["LOGIN_SUCCESS", "LOGIN_FAILED", "UNAUTHORIZED_ACCESS", "USER_UPDATED", "ASSET_CREATED",
           "INCIDENT_CREATED", "INCIDENT_STATUS_CHANGED", "VULN_CREATED", "THREAT_CREATED", "ACTION_UPDATED"]
SEVERITIES = ["Information", "Warning", "Error", "Critical"]
SERVICES = ["users", "assets", "incidents", "threats", "vulnerabilities", "playbooks"]
DAY = None


def seed(connection):
    """Insert 30,000 log records with timestamps over the last 90 days."""
    global DAY
    rows = []
    for _ in range(30000):
        rows.append((random.randint(1, 8), random.choice(ACTIONS), "Profiling workload record",
                     f"-{random.randint(0, 129600)} minutes", random.choices(SEVERITIES, [70, 20, 7, 3])[0],
                     random.choice(SERVICES)))
    connection.executemany(
        "INSERT INTO logs (user_id, action, description, timestamp, severity, related_service) "
        "VALUES (?, ?, ?, datetime('now', 'localtime', ?), ?, ?)", rows)
    DAY = connection.execute("SELECT date('now', 'localtime', '-10 days')").fetchone()[0]


def workload():
    """The requests sent on every pass."""
    week_start = profiling_date(-14)
    week_end = profiling_date(-7)
    return [
        ("search one day", "GET", f"/logs/search?date={DAY}", "auditor", None),
        ("search one week", "GET", f"/logs/search?from={week_start}&to={week_end}", "auditor", None),
        ("search action in range", "GET", f"/logs/search?action=LOGIN_FAILED&from={week_start}&to={week_end}",
         "admin", None),
        ("search severity on a day", "GET", f"/logs/search?severity=Critical&date={DAY}", "analyst", None),
        ("logs of one user", "GET", "/logs/user/4", "auditor", None),
        ("newest 100 logs", "GET", "/logs?limit=100", "admin", None),
        ("one log record", "GET", "/logs/15000", "analyst", None),
    ]


def profiling_date(days):
    """Return the local date ``days`` from today as stored by SQLite."""
    from common.db import Database

    with Database.session() as connection:
        return connection.execute("SELECT date('now', 'localtime', ?)", (f"{days} days",)).fetchone()[0]


LINE_TARGETS = [(LogRepository, "filter_logs"), (BaseRepository, "fetch_all"), (Log, "from_row")]
MEMORY_TARGETS = [(LogRepository, "filter_logs")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])
