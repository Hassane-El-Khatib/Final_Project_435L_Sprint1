"""Creates Flask applications configured the same way for every service."""

import logging
import time

from flask import Flask, g, request

from common import config
from common.errors import register_error_handlers
from common.health import register_health_routes

FAULT_HEADER = "X-Fault-Injection"


class SimulatedFailure(RuntimeError):
    """Raised on purpose to demonstrate how unexpected server errors are handled."""


def create_app(service_name):
    """Return a Flask app named after the service, with JSON errors, health routes and timing."""
    app = Flask(service_name)
    app.json.sort_keys = False
    app.config["FAULT_INJECTION"] = config.FAULT_INJECTION
    logging.basicConfig(level=logging.INFO, format=f"%(asctime)s [{service_name}] %(levelname)s %(message)s")
    register_error_handlers(app)
    register_health_routes(app)

    @app.before_request
    def start_timer_and_inject_faults():
        g.started_at = time.perf_counter()
        if app.config["FAULT_INJECTION"] and request.headers.get(FAULT_HEADER) == "500":
            raise SimulatedFailure(f"Simulated failure in {service_name} at {request.path} (DB_PATH={config.DB_PATH})")

    @app.after_request
    def add_timing_header(response):
        started = g.get("started_at")
        if started is not None:
            response.headers["X-Response-Time-ms"] = f"{(time.perf_counter() - started) * 1000:.2f}"
        return response

    return app


def run_service(app):
    """Start the app on the host and port assigned to its service name."""
    app.run(host=config.HOST, port=config.PORTS[app.name], debug=False, use_reloader=False, threaded=True)
