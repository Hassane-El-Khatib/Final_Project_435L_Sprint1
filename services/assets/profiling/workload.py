"""Repeatable profiling workload for the Asset Management Service.

Developed by: Yehia Afesh

Data set: 5,000 generated assets, 20,000 incidents and 20,000 vulnerabilities spread over them.
Workload: what an analyst does while triaging - open several asset records (with their related
incidents and vulnerabilities), search by name, department, IP and criticality, and the
administrator's filtered listing.
"""

import os
import random

from common.base_repository import BaseRepository
from services.assets.models import Asset
from services.assets.repository import AssetRepository
from tools import profiling

os.environ.setdefault("CACHE_ENABLED", "false")

SERVICE = "assets"
REPEAT = 20
TYPES = ["Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource"]
DEPARTMENTS = ["IT", "Finance", "Human Resources", "Marketing", "Sales", "Operations"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]
CATEGORIES = ["Malware", "Unauthorized Access", "Phishing", "Data Leakage", "Account Compromise"]
STATUSES = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]


def seed(connection):
    """Insert 5,000 assets, 20,000 incidents and 20,000 vulnerabilities."""
    connection.executemany(
        "INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department, criticality, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(f"ASSET-{n:05d}", random.choice(TYPES), f"10.{n // 65536}.{n // 256 % 256}.{n % 256}",
          random.randint(1, 6), random.choice(DEPARTMENTS), random.choice(SEVERITIES),
          random.choice(["Active", "Active", "Active", "Inactive", "Under Maintenance"])) for n in range(1, 5001)])
    connection.executemany(
        "INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(f"Generated incident {n}", "Profiling workload incident description", random.choice(CATEGORIES),
          random.choice(SEVERITIES), random.choice([4, 5]), random.randint(1, 5008), random.choice(STATUSES))
         for n in range(20000)])
    connection.executemany(
        "INSERT OR IGNORE INTO vulnerabilities (title, description, cve_id, cvss_score, severity, asset_id, "
        "discovery_source, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [(f"Generated vulnerability {n}", "Profiling workload vulnerability", f"CVE-2024-{n:05d}", 7.5, "High",
          random.randint(1, 5008), "Nessus scan", "Open") for n in range(20000)])


def workload():
    """The requests sent on every pass."""
    details = [("asset detail", "GET", f"/assets/{asset_id}", "analyst", None) for asset_id in (1, 250, 1200, 3333)]
    return details + [
        ("search by name", "GET", "/assets/search?name=ASSET-012", "analyst", None),
        ("search by department", "GET", "/assets/search?department=finance&criticality=Critical", "analyst", None),
        ("search by ip", "GET", "/assets/search?ip=10.0.19.136", "auditor", None),
        ("list inactive assets", "GET", "/assets?status=Inactive", "admin", None),
    ]


LINE_TARGETS = [(AssetRepository, "get_with_owner"), (AssetRepository, "related_incidents"),
                (AssetRepository, "related_vulnerabilities"), (AssetRepository, "get_details"),
                (BaseRepository, "fetch_all"), (Asset, "to_dict")]
MEMORY_TARGETS = [(AssetRepository, "search_assets"), (AssetRepository, "get_details")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])