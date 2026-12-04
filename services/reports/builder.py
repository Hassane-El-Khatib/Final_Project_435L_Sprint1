"""Builds each report from the aggregate queries."""

from collections import Counter

from common.constants import (
    ASSET_STATUSES,
    ASSET_TYPES,
    INCIDENT_CATEGORIES,
    INCIDENT_FLOW,
    LOG_SEVERITIES,
    ROLES,
    SERVICES,
    SEVERITIES,
    THREAT_TYPES,
    VULN_FLOW,
)
from services.reports.repository import ReportRepository

OPEN_INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated")
CLOSED_VULNERABILITY_STATUSES = ("Resolved", "Closed")


def distribution(rows, position, allowed_values):
    """Sum the counts of ``rows`` by the value at ``position``; every allowed value appears, with 0 if absent."""
    result = {value: 0 for value in allowed_values}
    for row in rows:
        result[row[position]] = result.get(row[position], 0) + row[-1]
    return result


def total(rows, condition=None):
    """Sum the counts of the rows that satisfy ``condition``."""
    return sum(row[-1] for row in rows if condition is None or condition(row))


class ReportBuilder:
    """One method per report; each returns a dictionary ready to be sent as JSON.

    Each report opens one database connection and reads every table it needs once
    (ReportRepository.crosstab), then derives totals and distributions in Python.
    """

    def __init__(self, repository=None):
        self.repo = repository or ReportRepository()

    def summary(self):
        """Overall security status."""
        severity_conditions = {severity: f"severity = '{severity}'" for severity in SEVERITIES}
        with self.repo.connection() as connection:
            users = self.repo.crosstab("users", ["role"], connection)
            assets = self.repo.conditional_counts("assets", {}, connection)
            incidents = self.repo.conditional_counts(
                "incidents", dict(severity_conditions, open=f"status IN {OPEN_INCIDENT_STATUSES}"), connection)
            threats = self.repo.conditional_counts("threats", {"critical": "severity = 'Critical'"}, connection)
            vulnerabilities = self.repo.conditional_counts(
                "vulnerabilities", {"open": f"status NOT IN {CLOSED_VULNERABILITY_STATUSES}",
                                    "critical": "severity = 'Critical'"}, connection)
        return {
            "users": total(users),
            "assets": assets["total"],
            "open_incidents": incidents["open"],
            "critical_threats": threats["critical"],
            "total_incidents": incidents["total"],
            "incidents_by_severity": {severity: incidents[severity] for severity in SEVERITIES},
            "threats": threats["total"],
            "open_vulnerabilities": vulnerabilities["open"],
            "critical_vulnerabilities": vulnerabilities["critical"],
            "users_by_role": distribution(users, 0, ROLES),
            "recent_activities": self.repo.recent_logs(5),
        }

    def incidents(self):
        """Incident statistics."""
        with self.repo.connection() as connection:
            rows = self.repo.crosstab(
                "incidents", ["severity", "status", "category", "assigned_analyst_id IS NULL"], connection)
        return {
            "total_incidents": total(rows),
            "open_incidents": total(rows, lambda row: row[1] in OPEN_INCIDENT_STATUSES),
            "unassigned_incidents": total(rows, lambda row: row[3] == 1),
            "by_severity": distribution(rows, 0, SEVERITIES),
            "by_status": distribution(rows, 1, INCIDENT_FLOW),
            "by_category": distribution(rows, 2, INCIDENT_CATEGORIES),
        }

    def assets(self):
        """Asset statistics."""
        with self.repo.connection() as connection:
            rows = self.repo.crosstab("assets", ["asset_type", "status", "criticality"], connection)
        critical = self.repo.critical_assets()
        return {
            "total_assets": total(rows),
            "critical_assets": {"count": len(critical), "assets": critical},
            "by_type": distribution(rows, 0, ASSET_TYPES),
            "by_status": distribution(rows, 1, ASSET_STATUSES),
            "by_criticality": distribution(rows, 2, SEVERITIES),
        }

    def threats(self):
        """Threat intelligence statistics."""
        with self.repo.connection() as connection:
            rows = self.repo.crosstab("threats", ["severity", "threat_type"], connection)
        return {
            "total_threats": total(rows),
            "by_severity": distribution(rows, 0, SEVERITIES),
            "by_type": distribution(rows, 1, THREAT_TYPES),
            "recent_threats": self.repo.recent_threats(5),
        }

    def vulnerabilities(self):
        """Vulnerability statistics."""
        with self.repo.connection() as connection:
            rows = self.repo.crosstab("vulnerabilities", ["severity", "status"], connection)
        critical = self.repo.critical_vulnerabilities()
        return {
            "total_vulnerabilities": total(rows),
            "open_vulnerabilities": total(rows, lambda row: row[1] not in CLOSED_VULNERABILITY_STATUSES),
            "average_cvss": self.repo.average_cvss(),
            "by_severity": distribution(rows, 0, SEVERITIES),
            "by_status": distribution(rows, 1, VULN_FLOW),
            "critical_vulnerabilities": {"count": len(critical), "vulnerabilities": critical},
        }

    def activity(self):
        """Security activity statistics from the audit log."""
        with self.repo.connection() as connection:
            rows = self.repo.crosstab("logs", ["action", "related_service", "severity"], connection)
        actions = Counter()
        for row in rows:
            actions[row[0]] += row[-1]
        successful = actions["LOGIN_SUCCESS"]
        failed = actions["LOGIN_FAILED"]
        top = sorted(actions.items(), key=lambda item: (-item[1], item[0]))[:5]
        return {
            "total_activities": total(rows),
            "login_attempts": successful + failed,
            "successful_logins": successful,
            "failed_logins": failed,
            "unauthorized_attempts": actions["UNAUTHORIZED_ACCESS"],
            "most_performed_actions": [{"action": action, "count": count} for action, count in top],
            "by_service": distribution(rows, 1, SERVICES),
            "by_severity": distribution(rows, 2, LOG_SEVERITIES),
        }
