"""Mock external threat-intelligence provider ("MockTI Labs") for local demonstrations.

Professional enhancement: External Threat-Intelligence Feed (test double of the external API).
Developed by: Abdul Rahman Habbal

It imitates a real provider: an API key is required, answers use the provider's own field names
(verdict, risk_score, labels, refs ...), and some records contain unsafe content (HTML, script tags,
javascript: links) so the SIDRMS client can show that external data is sanitised.

Failure modes for the demonstrations (POST /admin/mode with {"mode": ...}):
    normal   answers immediately
    slow     waits FEED_SLOW_SECONDS (default 5) before answering -> client timeout
    down     answers 503 Service Unavailable
    garbage  answers 200 with an HTML page instead of JSON

Run locally: python external/mock_threat_feed/app.py   (port 5010)
"""

import json
import os
import time
from pathlib import Path

from flask import Flask, jsonify, request

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")
except ImportError:
    pass

app = Flask("mock_threat_feed")
API_KEY = os.getenv("MOCK_FEED_API_KEY") or os.getenv("THREAT_FEED_API_KEY") or "mock-feed-local-key"
SLOW_SECONDS = float(os.getenv("FEED_SLOW_SECONDS", "5"))
INDICATORS = json.loads((Path(__file__).resolve().parent / "indicators.json").read_text())
state = {"mode": "normal", "requests": 0}
MODES = ("normal", "slow", "down", "garbage")


def authorised():
    """Return True if the request carries the provider API key."""
    return request.headers.get("X-API-Key") == API_KEY


@app.route("/api/v1/indicators/<kind>/<path:value>", methods=["GET"])
def indicator(kind, value):
    """Return the provider's record for one indicator."""
    state["requests"] += 1
    if not authorised():
        return jsonify({"error": "invalid API key"}), 401
    if state["mode"] == "down":
        return jsonify({"error": "maintenance in progress"}), 503
    if state["mode"] == "slow":
        time.sleep(SLOW_SECONDS)
    if state["mode"] == "garbage":
        return "<html><body>Gateway error page</body></html>", 200, {"Content-Type": "text/html"}
    record = INDICATORS.get(kind, {}).get(value.lower())
    if record is None:
        return jsonify({"error": "indicator not found", "ioc": value}), 404
    return jsonify({"provider": "MockTI Labs", "api_version": "1.4", "data": dict(record, ioc=value)}), 200


@app.route("/admin/mode", methods=["GET", "POST"])
def mode():
    """Show or change the failure mode (requires the API key)."""
    if not authorised():
        return jsonify({"error": "invalid API key"}), 401
    if request.method == "POST":
        wanted = (request.get_json(silent=True) or {}).get("mode")
        if wanted not in MODES:
            return jsonify({"error": f"mode must be one of {', '.join(MODES)}"}), 400
        state["mode"] = wanted
    return jsonify(state), 200


@app.route("/health", methods=["GET"])
def health():
    """Liveness probe."""
    return jsonify({"status": "UP", "service": "mock_threat_feed", "mode": state["mode"]}), 200


if __name__ == "__main__":
    app.run(host=os.getenv("SERVICE_HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5010")), threaded=True)
