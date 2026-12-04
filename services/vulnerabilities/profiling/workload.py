"""Repeatable profiling workload for the Vulnerability Management Service.

Developed by: Yehia Afesh

Data set: 40,000 generated vulnerabilities (unique CVE ids) on the 8 seed assets.
Workload: a scanner-triage session - look up specific CVEs, a partial CVE search, the open
vulnerabilities of one asset, the open-status listing, one record, and one status update.
"""

import os
import random

from common.base_repository import BaseRepository
from services.vulnerabilities.models import Vulnerability
from services.vulnerabilities.repository import VulnerabilityRepository
from tools import profiling

os.environ.setdefault("CACHE_ENABLED", "false")

SERVICE = "vulnerabilities"
REPEAT = 20
BANDS = [(2.5, "Low"), (5.5, "Medium"), (7.8, "High"), (9.6, "Critical")]
STATUSES = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]


def seed(connection):
    """Insert 40,000 vulnerabilities."""
    rows = []
    for n in range(40000):
        score, severity = random.choice(BANDS)
        rows.append((f"Generated vulnerability {n}", "Profiling workload vulnerability description",
                     f"CVE-{random.randint(2015, 2025)}-{10000 + n}", score, severity, random.randint(1, 8),
                     "Nessus scan", random.choice(STATUSES)))
    connection.executemany(
        "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, asset_id, "
        "discovery_source, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)


def workload():
    """The requests sent on every pass."""
    lookups = [("exact CVE lookup", "GET", f"/vulnerabilities/search?cve_id={cve}", "analyst", None)
               for cve in ("CVE-2021-44228", "cve-2020-1472", "CVE-2023-44487")]
    return lookups + [
        ("partial CVE search", "GET", "/vulnerabilities/search?cve_id=2021-4422", "analyst", None),
        ("critical on one asset", "GET", "/vulnerabilities/search?asset_id=3&severity=Critical&status=Open",
         "auditor", None),
        ("open vulnerabilities", "GET", "/vulnerabilities?status=Open", "admin", None),
        ("one vulnerability", "GET", "/vulnerabilities/20000", "analyst", None),
    ]


LINE_TARGETS = [(VulnerabilityRepository, "search_vulnerabilities"), (BaseRepository, "fetch_all"),
                (Vulnerability, "from_row"), (Vulnerability, "to_dict")]
MEMORY_TARGETS = [(VulnerabilityRepository, "search_vulnerabilities")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])