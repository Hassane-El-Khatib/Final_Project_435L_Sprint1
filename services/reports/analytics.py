"""Security data analytics: trends, distributions, response times and the riskiest assets.

Professional enhancement: Security Data Analytics.
Developed by: Abdul Rahman Habbal

Data sources: the incidents, vulnerabilities, threats, assets and response_actions tables
(read only). Intended users: Security Administrators and SOC analysts deciding where to focus,
and Auditors checking how fast incidents are handled.
"""

import statistics
from datetime import date, datetime, timedelta

from flask import Blueprint, g, request

from common.auth import require_roles
from common.constants import ADMIN, ANALYST, AUDITOR, SEVERITIES
from common.db import Database
from common.responses import success
from common.validators import Validator

blueprint = Blueprint("analytics", __name__)
ROLES = (ADMIN, ANALYST, AUDITOR)
SEVERITY_WEIGHTS = {"Low": 1, "Medium": 2, "High": 5, "Critical": 10}
OPEN_INCIDENT = ("Open", "Under Investigation", "Mitigated")
OPEN_VULNERABILITY = ("Open", "Under Investigation", "In Progress")
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def rows(sql, params=()):
    """Run a read-only query and return plain rows."""
    with Database.session() as connection:
        return connection.execute(sql, params).fetchall()


def percent(part, whole):
    """Return part/whole as a percentage with one decimal, or 0.0."""
    return round(part * 100 / whole, 1) if whole else 0.0


def hours_between(start, end):
    """Return the hours between two stored timestamps, or None if one is missing or unreadable."""
    try:
        return (datetime.strptime(end, TIME_FORMAT) - datetime.strptime(start, TIME_FORMAT)).total_seconds() / 3600
    except (TypeError, ValueError):
        return None


def duration_stats(pairs):
    """Summarise (start, end) pairs; negative or unreadable durations are excluded and counted."""
    durations, excluded = [], 0
    for start, end in pairs:
        hours = hours_between(start, end)
        if hours is None or hours < 0:
            excluded += 1
        else:
            durations.append(hours)
    if not durations:
        return {"count": 0, "mean_hours": None, "median_hours": None, "max_hours": None, "excluded_records": excluded}
    return {"count": len(durations), "mean_hours": round(statistics.mean(durations), 1),
            "median_hours": round(statistics.median(durations), 1), "max_hours": round(max(durations), 1),
            "excluded_records": excluded}


def period_start(day, interval):
    """Return the first day of the bucket that contains ``day``."""
    return day - timedelta(days=day.weekday()) if interval == "week" else day


def respond(name, data):
    """Wrap an analytics result like the other reports."""
    return success(data, f"{name} analytics generated successfully", generated_by=g.user["username"],
                   generated_at=datetime.now().strftime(TIME_FORMAT))


@blueprint.route("/reports/analytics/incident-trends", methods=["GET"])
@require_roles(*ROLES)
def incident_trends():
    """Incidents created per day or week over the last N days, split by severity.

    Query: days (1-365, default 30), interval (day or week, default day).
    Developed by: Abdul Rahman Habbal
    """
    Validator.only_query(["days", "interval"])
    days = Validator.query_integer(request.args.get("days", "30"), "days", 1, 365)
    interval = Validator.enum(request.args.get("interval", "day"), ["day", "week"], "interval")
    today = date.today()
    first = today - timedelta(days=days - 1)
    buckets = {}
    cursor = period_start(first, interval)
    while cursor <= today:
        buckets[cursor.isoformat()] = {severity: 0 for severity in SEVERITIES}
        cursor += timedelta(days=7 if interval == "week" else 1)
    for created_day, severity, count in rows(
            "SELECT date(created_at), severity, COUNT(*) FROM incidents WHERE date(created_at) >= ? "
            "GROUP BY 1, 2", (first.isoformat(),)):
        key = period_start(date.fromisoformat(created_day), interval).isoformat()
        if key in buckets:
            buckets[key][severity] += count
    series = [{"period": key, "total": sum(values.values()), "by_severity": values} for key, values in buckets.items()]
    totals = [point["total"] for point in series]
    half = len(totals) // 2
    earlier, later = sum(totals[:half]), sum(totals[half:])
    busiest = max(series, key=lambda point: point["total"]) if series else None
    return respond("Incident trend", {
        "days": days, "interval": interval, "from": first.isoformat(), "to": today.isoformat(),
        "total_incidents": sum(totals),
        "average_per_period": round(sum(totals) / len(totals), 2) if totals else 0,
        "busiest_period": busiest["period"] if busiest and busiest["total"] else None,
        "change_second_half_percent": round((later - earlier) * 100 / earlier, 1) if earlier else None,
        "series": series,
    })


@blueprint.route("/reports/analytics/severity-distribution", methods=["GET"])
@require_roles(*ROLES)
def severity_distribution():
    """Share of each severity among incidents, open incidents, vulnerabilities and threats.

    Developed by: Abdul Rahman Habbal
    """
    Validator.only_query([])
    sources = {
        "incidents": ("incidents", None),
        "open_incidents": ("incidents", f"status IN {OPEN_INCIDENT}"),
        "vulnerabilities": ("vulnerabilities", None),
        "open_vulnerabilities": ("vulnerabilities", f"status IN {OPEN_VULNERABILITY}"),
        "threats": ("threats", None),
    }
    result = {}
    for name, (table, condition) in sources.items():
        counts = {severity: 0 for severity in SEVERITIES}
        where = f" WHERE {condition}" if condition else ""
        for severity, count in rows(f"SELECT severity, COUNT(*) FROM {table}{where} GROUP BY severity"):
            counts[severity] = count
        whole = sum(counts.values())
        result[name] = {"total": whole, "by_severity": {severity: {"count": count, "percent": percent(count, whole)}
                                                        for severity, count in counts.items()}}
    return respond("Severity distribution", result)


@blueprint.route("/reports/analytics/response-times", methods=["GET"])
@require_roles(*ROLES)
def response_times():
    """How long incidents and vulnerabilities take to resolve, and how far playbooks are completed.

    Developed by: Abdul Rahman Habbal
    """
    Validator.only_query([])
    incidents = rows("SELECT severity, created_at, resolved_at FROM incidents WHERE resolved_at IS NOT NULL")
    by_severity = {severity: duration_stats([(r[1], r[2]) for r in incidents if r[0] == severity])
                   for severity in SEVERITIES}
    now = datetime.now().strftime(TIME_FORMAT)
    open_ages = [(r[0], now) for r in rows(f"SELECT created_at FROM incidents WHERE status IN {OPEN_INCIDENT}")]
    vulnerabilities = rows("SELECT created_at, resolved_at FROM vulnerabilities WHERE resolved_at IS NOT NULL")
    actions = rows("SELECT status, COUNT(*) FROM response_actions GROUP BY status")
    action_counts = {status: count for status, count in actions}
    total_actions = sum(action_counts.values())
    return respond("Response time", {
        "incident_resolution": dict(duration_stats([(r[1], r[2]) for r in incidents]), by_severity=by_severity),
        "open_incident_age": duration_stats(open_ages),
        "vulnerability_resolution": duration_stats([(r[0], r[1]) for r in vulnerabilities]),
        "playbook_actions": {"total": total_actions, "completed": action_counts.get("Completed", 0),
                             "in_progress": action_counts.get("In Progress", 0),
                             "pending": action_counts.get("Pending", 0),
                             "completion_rate_percent": percent(action_counts.get("Completed", 0), total_actions)},
    })


@blueprint.route("/reports/analytics/top-assets", methods=["GET"])
@require_roles(*ROLES)
def top_assets():
    """Assets ranked by a risk score built from their open incidents and open vulnerabilities.

    risk_score = sum of severity weights (Low 1, Medium 2, High 5, Critical 10) of the asset's open
    incidents and open vulnerabilities. Query: limit (1-50, default 5).
    Developed by: Abdul Rahman Habbal
    """
    Validator.only_query(["limit"])
    limit = Validator.query_integer(request.args.get("limit", "5"), "limit", 1, 50)
    weight = "CASE severity " + " ".join(f"WHEN '{s}' THEN {w}" for s, w in SEVERITY_WEIGHTS.items()) + " ELSE 0 END"
    sql = (
        "SELECT a.asset_id, a.asset_name, a.asset_type, a.criticality, "
        "COALESCE(i.total, 0), COALESCE(i.open, 0), COALESCE(i.score, 0), COALESCE(v.open, 0), COALESCE(v.score, 0) "
        "FROM assets a "
        f"LEFT JOIN (SELECT asset_id, COUNT(*) AS total, SUM(status IN {OPEN_INCIDENT}) AS open, "
        f"SUM(CASE WHEN status IN {OPEN_INCIDENT} THEN {weight} ELSE 0 END) AS score "
        "FROM incidents GROUP BY asset_id) i ON i.asset_id = a.asset_id "
        f"LEFT JOIN (SELECT asset_id, SUM(status IN {OPEN_VULNERABILITY}) AS open, "
        f"SUM(CASE WHEN status IN {OPEN_VULNERABILITY} THEN {weight} ELSE 0 END) AS score "
        "FROM vulnerabilities GROUP BY asset_id) v ON v.asset_id = a.asset_id "
        "WHERE COALESCE(i.score, 0) + COALESCE(v.score, 0) > 0 "
        "ORDER BY COALESCE(i.score, 0) + COALESCE(v.score, 0) DESC, a.asset_id LIMIT ?"
    )
    ranking = [{"asset_id": r[0], "asset_name": r[1], "asset_type": r[2], "criticality": r[3],
                "incidents_total": r[4], "open_incidents": r[5], "open_vulnerabilities": r[7],
                "risk_score": r[6] + r[8]} for r in rows(sql, (limit,))]
    return respond("Top affected assets", {"limit": limit, "weights": SEVERITY_WEIGHTS, "assets": ranking})
