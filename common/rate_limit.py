"""Sliding-window rate limiting for sensitive or expensive endpoints.

Professional enhancement: Rate Limiting and Throttling.
Developed by: Hassane El Khatib

Limits are written as "requests/seconds" and read from environment variables, for example
RATE_LIMIT_LOGIN=5/60 allows five login attempts per minute from one client. A request over
the limit is refused with 429 Too Many Requests, a Retry-After header and an audit record.
Every limited response carries X-RateLimit-Limit, X-RateLimit-Remaining and X-RateLimit-Window.

The client address is the address of the TCP connection. The X-Forwarded-For header is ignored
unless TRUST_PROXY_HEADERS=true, because any client can write that header and would otherwise get
a fresh limit on every request by sending a different made-up address.
"""

import os
import threading
import time
from collections import deque
from functools import wraps

from flask import current_app, g, request

from common.errors import TooManyRequestsError, ValidationError

_limiters = {}
_registry_lock = threading.Lock()


def parse_limit(text):
    """Turn "5/60" into (5, 60.0); reject anything else."""
    try:
        count, seconds = text.split("/")
        count, seconds = int(count), float(seconds)
    except (AttributeError, ValueError):
        raise ValueError(f"Rate limit must look like 5/60, got {text!r}") from None
    if count < 1 or seconds <= 0:
        raise ValueError(f"Rate limit must allow at least 1 request in a positive window, got {text!r}")
    return count, seconds


class SlidingWindowLimiter:
    """Counts the requests of each key inside a moving time window (thread-safe)."""

    SWEEP_EVERY = 1000

    def __init__(self, limit, window_seconds, clock=time.monotonic):
        self.limit = limit
        self.window = window_seconds
        self.clock = clock
        self.hits = {}
        self.lock = threading.Lock()
        self.calls = 0

    def _sweep(self, now):
        """Forget keys whose last request left the window, so memory does not grow with every new key."""
        for key in [key for key, queue in self.hits.items() if not queue or queue[-1] <= now - self.window]:
            del self.hits[key]

    def hit(self, key):
        """Record one request for ``key``; return (allowed, remaining, retry_after_seconds)."""
        now = self.clock()
        with self.lock:
            self.calls += 1
            if self.calls % self.SWEEP_EVERY == 0:
                self._sweep(now)
            queue = self.hits.setdefault(key, deque())
            while queue and queue[0] <= now - self.window:
                queue.popleft()
            if len(queue) >= self.limit:
                retry_after = max(1, int(queue[0] + self.window - now + 0.999))
                return False, 0, retry_after
            queue.append(now)
            return True, self.limit - len(queue), 0

    def reset(self):
        """Forget every recorded request."""
        with self.lock:
            self.hits.clear()


def get_limiter(name, default):
    """Return the shared limiter called ``name``, configured from RATE_LIMIT_<NAME>."""
    with _registry_lock:
        if name not in _limiters:
            limit, window = parse_limit(os.getenv(f"RATE_LIMIT_{name.upper()}", default))
            _limiters[name] = SlidingWindowLimiter(limit, window)
        return _limiters[name]


def reset_all():
    """Clear every limiter (used by tests and by the reset endpoint of a demo)."""
    with _registry_lock:
        for limiter in _limiters.values():
            limiter.reset()


def trust_proxy_headers():
    """Return True only when TRUST_PROXY_HEADERS=true (the services run behind a trusted reverse proxy)."""
    return os.getenv("TRUST_PROXY_HEADERS", "false").lower() == "true"


def client_ip():
    """Return the client address: the TCP peer, or the first X-Forwarded-For hop behind a trusted proxy."""
    forwarded = request.headers.get("X-Forwarded-For", "") if trust_proxy_headers() else ""
    return forwarded.split(",")[0].strip() if forwarded.strip() else (request.remote_addr or "unknown")


def by_ip():
    """Rate-limit key: the client IP address."""
    return f"ip:{client_ip()}"


def by_user():
    """Rate-limit key: the authenticated user (falls back to the IP)."""
    user = getattr(g, "user", None) or {}
    return f"user:{user.get('user_id')}" if user.get("user_id") else by_ip()


def enabled():
    """Return False when RATE_LIMIT_ENABLED=false (for example during load tests)."""
    return os.getenv("RATE_LIMIT_ENABLED", "true").lower() != "false"


def rate_limit(name, default="5/60", key=by_ip):
    """Decorator that refuses requests above the configured rate with 429."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not enabled():
                return view(*args, **kwargs)
            try:
                limiter = get_limiter(name, default)
            except ValueError as exc:
                raise ValidationError(str(exc)) from None
            caller = key()
            allowed, remaining, retry_after = limiter.hit(caller)
            headers = {
                "X-RateLimit-Limit": str(limiter.limit),
                "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Window": f"{limiter.window:g}s",
            }
            if not allowed:
                from common.clients import log_event

                user = getattr(g, "user", None) or {}
                log_event(user.get("user_id"), "RATE_LIMITED",
                          f"{caller} exceeded {limiter.limit} requests per {limiter.window:g}s on "
                          f"{request.method} {request.path}", "Warning", current_app.name)
                raise TooManyRequestsError(
                    f"Too many requests: limit is {limiter.limit} per {limiter.window:g} seconds. "
                    f"Retry in {retry_after} seconds.",
                    headers=dict(headers, **{"Retry-After": str(retry_after)}),
                )
            response = current_app.make_response(view(*args, **kwargs))
            for header, value in headers.items():
                response.headers[header] = value
            return response

        return wrapper

    return decorator
