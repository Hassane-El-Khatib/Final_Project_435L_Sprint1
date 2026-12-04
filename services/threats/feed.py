"""Client for the external threat-intelligence feed: retrieval, normalisation and safe handling.

Professional enhancements: External Threat-Intelligence Feed and Circuit Breaker Pattern.
Developed by: Abdul Rahman Habbal

External data is never trusted:
- only IP addresses, domains and file hashes that passed our own validation are sent to the feed;
- the answer must be JSON with the expected fields, otherwise it is rejected (502);
- text is stripped of HTML, control characters and trimmed; tags are reduced to safe slugs;
- only https:// references are kept; scores are clamped to 0-100; dates are re-formatted;
- the provider's verdict is mapped to our own small vocabulary.
Every call goes through a circuit breaker with a short timeout, so a slow or failing feed costs
at most FEED_TIMEOUT_SECONDS per request while the circuit is closed, and nothing once it opens.
"""

import html
import os
import re
from datetime import datetime
from urllib.parse import quote, urlparse

import requests

from common.circuit_breaker import CircuitBreaker

FEED_URL = os.getenv("THREAT_FEED_URL", "http://127.0.0.1:5010")
FEED_API_KEY = os.getenv("THREAT_FEED_API_KEY", "mock-feed-local-key")
FEED_TIMEOUT_SECONDS = float(os.getenv("THREAT_FEED_TIMEOUT_SECONDS", "2"))
SOURCE_NAME = "MockTI Labs"

FEED_KINDS = {"IP Address": "ip", "Domain": "domain", "File Hash": "hash"}
VERDICTS = {"MALICIOUS": "malicious", "SUSPICIOUS": "suspicious", "BENIGN": "benign", "TEST_FILE": "test"}
TAG_PATTERN = re.compile(r"[^a-z0-9-]")
TAGS_LIMIT = 10
REFERENCES_LIMIT = 5
SUMMARY_LIMIT = 300


class FeedUnavailable(Exception):
    """The feed could not be reached in time or answered with a server error."""


class FeedBadResponse(Exception):
    """The feed answered, but not with the data we expect."""


breaker = CircuitBreaker(
    "threat-intelligence-feed",
    failure_threshold=int(os.getenv("FEED_BREAKER_FAILURES", "3")),
    recovery_timeout=float(os.getenv("FEED_BREAKER_RECOVERY_SECONDS", "30")),
    failure_exceptions=(FeedUnavailable, FeedBadResponse),
)


def clean_text(value, limit):
    """Decode entities first, then remove scripts, tags and any leftover angle brackets, control characters; trim.

    Decoding comes first so that an encoded tag such as &lt;script&gt; cannot survive as a real tag, and it is
    repeated so that double-encoded text (&amp;lt;script&amp;gt;) is caught too.
    """
    if not isinstance(value, str):
        return None
    text = value
    for _ in range(3):
        decoded = html.unescape(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"<(script|style)\b.*?(</\1\s*>|$)", "", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]*>", "", text)
    text = text.replace("<", "").replace(">", "")
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] if text else None


def clean_tags(values):
    """Keep at most TAGS_LIMIT lowercase slugs made of letters, digits and dashes."""
    tags = []
    for value in values if isinstance(values, list) else []:
        tag = TAG_PATTERN.sub("", (clean_text(value, 40) or "").lower().replace(" ", "-"))
        if tag and tag not in tags:
            tags.append(tag)
    return tags[:TAGS_LIMIT]


def clean_references(values):
    """Keep only well-formed https:// links."""
    links = []
    for value in values if isinstance(values, list) else []:
        if isinstance(value, str) and len(value) <= 300:
            parsed = urlparse(value.strip())
            if parsed.scheme == "https" and parsed.netloc:
                links.append(value.strip())
    return links[:REFERENCES_LIMIT]


def clean_date(value):
    """Turn an ISO-8601 timestamp into YYYY-MM-DD HH:MM:SS, or None if it is not one."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def clean_score(value):
    """Return the score as an integer between 0 and 100."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return int(min(100, max(0, value)))


def normalise(payload):
    """Convert the provider's answer into the SIDRMS enrichment format, or raise FeedBadResponse."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        raise FeedBadResponse("feed answer has no data object")
    data = payload["data"]
    if "verdict" not in data:
        raise FeedBadResponse("feed answer has no verdict")
    return {
        "source": clean_text(payload.get("provider"), 60) or SOURCE_NAME,
        "reputation": VERDICTS.get(str(data.get("verdict")).upper(), "unknown"),
        "confidence": clean_score(data.get("risk_score")),
        "tags": clean_tags(data.get("labels")),
        "summary": clean_text(data.get("summary"), SUMMARY_LIMIT),
        "references": clean_references(data.get("refs")),
        "first_seen": clean_date(data.get("first_seen")),
        "last_seen": clean_date(data.get("last_seen")),
    }


def _fetch(kind, value):
    """One HTTP call to the feed; network problems and 5xx answers count as failures for the breaker."""
    url = f"{FEED_URL}/api/v1/indicators/{kind}/{quote(value, safe='')}"
    try:
        response = requests.get(url, headers={"X-API-Key": FEED_API_KEY}, timeout=FEED_TIMEOUT_SECONDS)
    except requests.Timeout:
        raise FeedUnavailable(f"no answer within {FEED_TIMEOUT_SECONDS:g} seconds") from None
    except requests.RequestException as exc:
        raise FeedUnavailable(f"cannot connect ({exc.__class__.__name__})") from None
    if response.status_code == 404:
        return None
    if response.status_code == 401:
        raise FeedBadResponse("the feed rejected our API key")
    if response.status_code >= 500:
        raise FeedUnavailable(f"feed answered HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError:
        raise FeedBadResponse("feed answer is not JSON") from None
    return normalise(payload)


def lookup(threat_type, value):
    """Return the normalised enrichment, None if the feed does not know the indicator.

    Raises CircuitOpenError, FeedUnavailable or FeedBadResponse.
    """
    return breaker.call(_fetch, FEED_KINDS[threat_type], value)
