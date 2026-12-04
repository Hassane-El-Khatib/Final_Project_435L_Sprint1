"""Tests for the security data analytics endpoints.

Professional enhancement: Security Data Analytics.
Developed by: Abdul Rahman Habbal
"""

from datetime import date, timedelta

import pytest

from common.db import Database
from services.reports.analytics import duration_stats, hours_between

ENDPOINTS = ["incident-trends", "severity-distribution", "response-times", "top-assets"]


def run(sql, params=()):
    with Database.session() as connection:
        connection.execute(sql, params)


@pytest.fixture
def history(test_db):
    """Add incidents with known creation and resolution times."""
    rows = [("High", "-3 days", "-2 days"), ("High", "-3 days", "-1 days"), ("Critical", "-1 days", None),
            ("Low", "-40 days", None)]
    for severity, created, resolved in rows:
        run("INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status, "
            "created_at, resolved_at) VALUES ('Analytics test', 'Analytics test incident', 'Other', ?, 4, 3, ?, "
            "datetime('now', 'localtime', ?), CASE WHEN ? IS NULL THEN NULL ELSE datetime('now', 'localtime', ?) END)",
            (severity, "Resolved" if resolved else "Open", created, resolved, resolved))


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_roles(client, auth, endpoint):
    for role in ("admin", "analyst", "auditor"):
        assert client.get(f"/reports/analytics/{endpoint}", headers=auth(role)).status_code == 200
    assert client.get(f"/reports/analytics/{endpoint}", headers=auth("employee")).status_code == 403


def test_daily_trend_is_zero_filled(client, auth, history):
    data = client.get("/reports/analytics/incident-trends?days=7", headers=auth("admin")).get_json()["data"]
    assert len(data["series"]) == 7
    by_day = {point["period"]: point for point in data["series"]}
    three_days_ago = (date.today() - timedelta(days=3)).isoformat()
    assert by_day[three_days_ago]["by_severity"]["High"] == 2
    assert data["total_incidents"] == 4 + 3


def test_weekly_trend_buckets_start_on_monday(client, auth):
    data = client.get("/reports/analytics/incident-trends?days=28&interval=week", headers=auth("admin")).get_json()
    assert all(date.fromisoformat(point["period"]).weekday() == 0 for point in data["data"]["series"])


@pytest.mark.parametrize("query", ["days=0", "days=366", "days=ten", "interval=month", "colour=red"])
def test_trend_validation(client, auth, query):
    assert client.get(f"/reports/analytics/incident-trends?{query}", headers=auth("admin")).status_code == 400


def test_severity_distribution_percentages(client, auth):
    data = client.get("/reports/analytics/severity-distribution", headers=auth("auditor")).get_json()["data"]
    assert data["incidents"]["by_severity"]["High"] == {"count": 1, "percent": 25.0}
    assert data["open_incidents"]["total"] == 2
    assert sum(v["percent"] for v in data["threats"]["by_severity"].values()) == pytest.approx(100.0)


def test_response_times(client, auth, history):
    data = client.get("/reports/analytics/response-times", headers=auth("admin")).get_json()["data"]
    high = data["incident_resolution"]["by_severity"]["High"]
    assert high["count"] == 2 and high["mean_hours"] == pytest.approx(36.0, abs=0.1)
    assert data["playbook_actions"] == {"total": 9, "completed": 1, "in_progress": 1, "pending": 7,
                                        "completion_rate_percent": 11.1}


def test_seed_records_resolved_before_creation_are_excluded(client, auth):
    data = client.get("/reports/analytics/response-times", headers=auth("admin")).get_json()["data"]
    assert data["incident_resolution"]["excluded_records"] == 2


def test_top_assets_ranking(client, auth):
    data = client.get("/reports/analytics/top-assets?limit=3", headers=auth("analyst")).get_json()["data"]
    names = [asset["asset_name"] for asset in data["assets"]]
    assert names[0] == "FIN-DB-01" and data["assets"][0]["risk_score"] == 5 + 10
    assert len(names) == 3


def test_top_assets_limit_validation(client, auth):
    assert client.get("/reports/analytics/top-assets?limit=51", headers=auth("admin")).status_code == 400


def test_duration_helpers():
    assert hours_between("2026-01-01 00:00:00", "2026-01-02 12:00:00") == 36
    assert hours_between("bad", "2026-01-01 00:00:00") is None
    stats = duration_stats([("2026-01-01 00:00:00", "2026-01-01 10:00:00"),
                            ("2026-01-02 00:00:00", "2026-01-01 00:00:00")])
    assert stats["count"] == 1 and stats["excluded_records"] == 1
