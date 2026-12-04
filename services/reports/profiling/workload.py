"""Repeatable profiling workload for the Security Reports Service.

Developed by: Abdul Rahman Habbal

Data set: 2,000 extra users, 3,000 assets, 30,000 incidents, 30,000 vulnerabilities,
20,000 threats and 60,000 audit records.
Workload: every report an administrator or auditor can generate, once per pass.
"""

import random

from services.reports.builder import ReportBuilder
from services.reports.repository import ReportRepository
from tools import profiling

SERVICE = "reports"
REPEAT = 10
SEVERITIES = ["Low", "Medium", "High", "Critical"]


def seed(connection):
    """Insert a large amount of data in every table the reports read."""
    connection.executemany(
        "INSERT INTO users (full_name, username, email, password_hash, department, role) "
        "VALUES (?, ?, ?, 'x', 'IT', ?)",
        [(f"User {n}", f"user{n}", f"user{n}@sidrms.com",
          random.choice(["Regular User", "Security Analyst", "Auditor"])) for n in range(2000)])
    connection.executemany(
        "INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department, criticality, status) "
        "VALUES (?, ?, '10.1.1.1', 1, 'IT', ?, ?)",
        [(f"ASSET-{n}", random.choice(["Server", "Workstation", "Database"]), random.choice(SEVERITIES),
          random.choice(["Active", "Inactive"])) for n in range(3000)])
    connection.executemany(
        "INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, assigned_analyst_id, "
        "status) VALUES ('Generated', 'Generated incident', ?, ?, 4, 1, ?, ?)",
        [(random.choice(["Malware", "Phishing", "Other"]), random.choice(SEVERITIES), random.choice([None, 2, 3]),
          random.choice(["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"])) for _ in range(30000)])
    connection.executemany(
        "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, asset_id, discovery_source, "
        "status) VALUES ('Generated', 'Generated vulnerability', ?, ?, ?, 1, 'Scan', ?)",
        [(f"CVE-2024-{100000 + n}", score, severity, random.choice(["Open", "In Progress", "Resolved", "Closed"]))
         for n, (score, severity) in enumerate(random.choice([(2.0, "Low"), (5.0, "Medium"), (8.0, "High"),
                                                              (9.5, "Critical")]) for _ in range(30000))])
    connection.executemany(
        "INSERT INTO threats (threat_type, threat_value, description, severity, source) "
        "VALUES ('Other', ?, 'Generated', ?, 'Feed')",
        [(f"indicator-{n}", random.choice(SEVERITIES)) for n in range(20000)])
    connection.executemany(
        "INSERT INTO logs (user_id, action, description, severity, related_service) VALUES (?, ?, 'x', ?, ?)",
        [(random.randint(1, 8),
          random.choice(["LOGIN_SUCCESS", "LOGIN_FAILED", "UNAUTHORIZED_ACCESS", "ASSET_UPDATED"]),
          random.choice(["Information", "Warning"]), random.choice(["users", "assets", "incidents"]))
         for _ in range(60000)])


def workload():
    """The requests sent on every pass."""
    return [(f"{name} report", "GET", f"/reports/{name}", "auditor", None)
            for name in ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity")]


LINE_TARGETS = [(ReportBuilder, "summary"), (ReportBuilder, "activity"), (ReportRepository, "count"),
                (ReportRepository, "crosstab"), (ReportRepository, "conditional_counts"),
                (ReportRepository, "group_count")]
MEMORY_TARGETS = [(ReportBuilder, "summary")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])
