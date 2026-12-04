"""Threat-intelligence enrichment endpoints of the threats service.

Professional enhancements: External Threat-Intelligence Feed and Circuit Breaker Pattern.
Developed by: Abdul Rahman Habbal
"""

import json

from flask import Blueprint, g, request

from common.auth import require_roles
from common.base_repository import BaseRepository
from common.circuit_breaker import CircuitOpenError
from common.clients import log_event
from common.constants import ADMIN, ANALYST
from common.errors import ApiError, NotFoundError, ServiceUnavailableError, ValidationError
from common.responses import success
from common.validators import Validator
from services.threats import feed
from services.threats.models import ThreatValueValidator

blueprint = Blueprint("enrichment", __name__)
value_validator = ThreatValueValidator()


class BadGatewayError(ApiError):
    """The external feed answered with data we cannot accept (502)."""

    status_code = 502


class EnrichmentRepository(BaseRepository):
    """Stored enrichments, newest last."""

    table = "threat_enrichments"
    id_column = "enrichment_id"
    columns = ("threat_id", "source", "reputation", "confidence", "tags", "summary", "references_json",
               "first_seen", "last_seen")

    def save(self, threat_id, data):
        """Store one normalised enrichment and return its id."""
        return self.insert({"threat_id": threat_id, "source": data["source"], "reputation": data["reputation"],
                            "confidence": data["confidence"], "tags": json.dumps(data["tags"]),
                            "summary": data["summary"], "references_json": json.dumps(data["references"]),
                            "first_seen": data["first_seen"], "last_seen": data["last_seen"]})

    def latest(self, threat_id):
        """Return the newest stored enrichment of a threat as a dictionary, or None."""
        row = self.fetch_one("SELECT * FROM threat_enrichments WHERE threat_id = ? "
                             "ORDER BY retrieved_at DESC, enrichment_id DESC LIMIT 1", (threat_id,))
        if row is None:
            return None
        return {"source": row["source"], "reputation": row["reputation"], "confidence": row["confidence"],
                "tags": json.loads(row["tags"]), "summary": row["summary"],
                "references": json.loads(row["references_json"]), "first_seen": row["first_seen"],
                "last_seen": row["last_seen"], "retrieved_at": row["retrieved_at"]}

    def threat(self, threat_id):
        """Return (threat_type, threat_value) of a stored threat, or None."""
        row = self.fetch_one("SELECT threat_type, threat_value FROM threats WHERE threat_id = ?", (threat_id,))
        return (row["threat_type"], row["threat_value"]) if row else None


enrichments = EnrichmentRepository()


def supported(threat_type):
    """Reject indicator types the feed cannot look up."""
    if threat_type not in feed.FEED_KINDS:
        raise ValidationError(f"The feed only supports: {', '.join(feed.FEED_KINDS)}")


def query_feed(threat_type, value, threat_id=None):
    """Ask the feed and translate failures to HTTP errors; fall back to the stored enrichment when possible."""
    try:
        return feed.lookup(threat_type, value), "live"
    except CircuitOpenError as exc:
        fallback = enrichments.latest(threat_id) if threat_id else None
        if fallback is not None:
            return fallback, "fallback"
        raise ServiceUnavailableError("Threat intelligence feed is unavailable (circuit open); retry later",
                                      headers={"Retry-After": str(exc.retry_after)}) from None
    except feed.FeedUnavailable as exc:
        fallback = enrichments.latest(threat_id) if threat_id else None
        if fallback is not None:
            return fallback, "fallback"
        raise ServiceUnavailableError(f"Threat intelligence feed is unavailable: {exc}") from None
    except feed.FeedBadResponse as exc:
        raise BadGatewayError(f"Threat intelligence feed returned unusable data: {exc}") from None


@blueprint.route("/threats/<int:threat_id>/enrich", methods=["POST"])
@require_roles(ADMIN, ANALYST)
def enrich_threat(threat_id):
    """Enrich a stored indicator from the external feed and keep the normalised result.

    When the feed is down or the circuit is open, the last stored enrichment is returned
    (served_from = fallback) if there is one; otherwise 503.
    Developed by: Abdul Rahman Habbal
    """
    threat = enrichments.threat(threat_id)
    if threat is None:
        raise NotFoundError(f"Threat {threat_id} not found")
    threat_type, value = threat
    supported(threat_type)
    data, served_from = query_feed(threat_type, value, threat_id)
    if data is None:
        return success({"threat_id": threat_id, "found": False, "source": feed.SOURCE_NAME, "served_from": "live"},
                       "The feed has no record of this indicator")
    if served_from == "live":
        enrichments.save(threat_id, data)
        data = enrichments.latest(threat_id)
        log_event(g.user["user_id"], "THREAT_ENRICHED",
                  f"Threat {threat_id} enriched from {data['source']}: {data['reputation']} ({data['confidence']})",
                  "Information", "threats")
    return success(dict(data, threat_id=threat_id, found=True, served_from=served_from),
                   "Enrichment retrieved" if served_from == "live" else
                   "Feed unavailable: showing the last stored enrichment")


@blueprint.route("/threats/feed/lookup", methods=["GET"])
@require_roles(ADMIN, ANALYST)
def lookup_indicator():
    """Look up an indicator that is not (yet) stored. Query: threat_type, value.

    Developed by: Abdul Rahman Habbal
    """
    Validator.only_query(["threat_type", "value"])
    if not request.args.get("threat_type") or not request.args.get("value"):
        raise ValidationError("Provide threat_type and value")
    threat_type = request.args["threat_type"]
    supported(threat_type)
    value = value_validator.validate(threat_type, request.args["value"])
    data, _ = query_feed(threat_type, value)
    if data is None:
        return success({"value": value, "found": False, "source": feed.SOURCE_NAME},
                       "The feed has no record of this indicator")
    return success(dict(data, value=value, found=True), "Indicator found in the feed")


@blueprint.route("/threats/feed/status", methods=["GET"])
@require_roles(ADMIN, ANALYST)
def feed_status():
    """Circuit breaker state, counters and recent transitions for the feed.

    Developed by: Abdul Rahman Habbal
    """
    return success(dict(feed.breaker.describe(), feed_url=feed.FEED_URL,
                        timeout_seconds=feed.FEED_TIMEOUT_SECONDS), "Feed circuit status")


@blueprint.route("/threats/feed/reset", methods=["POST"])
@require_roles(ADMIN)
def reset_breaker():
    """Close the circuit manually (for example after the provider confirms the outage is over).

    Developed by: Abdul Rahman Habbal
    """
    feed.breaker.reset()
    log_event(g.user["user_id"], "FEED_CIRCUIT_RESET", "Threat feed circuit closed manually", "Warning", "threats")
    return success(feed.breaker.describe(), "Circuit closed")
