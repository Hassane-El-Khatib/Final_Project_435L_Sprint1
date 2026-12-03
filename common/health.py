"""Health (liveness) and readiness endpoints added to every service.

Professional enhancement: Health and Readiness Checks.
Developed by: Hassane El Khatib

GET /health  answers 200 as long as the process can serve HTTP (used by Docker HEALTHCHECK).
GET /ready   checks the database and the services this service depends on. It answers 200
             (READY) when every required dependency works, 200 (DEGRADED) when only an
             optional one is down, and 503 (NOT_READY) when a required one is down.
"""

import time

import requests
from flask import jsonify

from common import config

STARTED_AT = time.time()
VERSION = "2.0.0"
PROBE_TIMEOUT_SECONDS = 1.5

REQUIRED_DEPENDENCIES = {
    "assets": ["users"],
    "incidents": ["users"],
    "playbooks": ["users"],
}

OPTIONAL_DEPENDENCIES = {
    "users": ["logs", "notifications"],
    "assets": ["logs"],
    "incidents": ["logs", "notifications"],
    "threats": ["logs", "notifications", "users"],
    "logs": [],
    "reports": [],
    "vulnerabilities": ["logs", "notifications", "users"],
    "notifications": ["logs"],
    "playbooks": ["logs", "notifications"],
}


def probe_service(name):
    """Call another service's /health and return its status and latency."""
    started = time.perf_counter()
    try:
        response = requests.get(f"{config.URLS[name]}/health", timeout=PROBE_TIMEOUT_SECONDS)
        healthy = response.status_code == 200
        detail = None if healthy else f"HTTP {response.status_code}"
    except requests.RequestException as exc:
        healthy = False
        detail = exc.__class__.__name__
    result = {"status": "UP" if healthy else "DOWN", "latency_ms": round((time.perf_counter() - started) * 1000, 1)}
    if detail:
        result["detail"] = detail
    return result


def probe_database():
    """Run a trivial query on the shared database and return its status and latency."""
    from common.db import Database

    started = time.perf_counter()
    problem = Database.ping()
    result = {"status": "UP" if problem is None else "DOWN",
              "latency_ms": round((time.perf_counter() - started) * 1000, 1)}
    if problem:
        result["detail"] = problem
    return result


def readiness(service_name):
    """Return (overall_status, checks) for the service."""
    checks = {"database": dict(probe_database(), required=True)}
    for name in REQUIRED_DEPENDENCIES.get(service_name, []):
        checks[name] = dict(probe_service(name), required=True)
    for name in OPTIONAL_DEPENDENCIES.get(service_name, []):
        checks[name] = dict(probe_service(name), required=False)
    required_down = [name for name, check in checks.items() if check["required"] and check["status"] == "DOWN"]
    optional_down = [name for name, check in checks.items() if not check["required"] and check["status"] == "DOWN"]
    if required_down:
        return "NOT_READY", checks
    if optional_down:
        return "DEGRADED", checks
    return "READY", checks


def register_health_routes(app):
    """Add /health and /ready to the app. Neither route needs a token nor reveals secrets."""

    @app.route("/health", methods=["GET"])
    def health():
        """Liveness probe: the process is running and can answer HTTP requests."""
        return jsonify({
            "status": "UP",
            "service": app.name,
            "version": VERSION,
            "uptime_seconds": round(time.time() - STARTED_AT, 1),
        }), 200

    @app.route("/ready", methods=["GET"])
    def ready():
        """Readiness probe: the database and the required services are reachable."""
        status, checks = readiness(app.name)
        body = {"status": status, "service": app.name, "checks": checks}
        return jsonify(body), 503 if status == "NOT_READY" else 200
