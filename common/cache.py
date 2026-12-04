"""Response caching for frequently read security data.

Professional enhancement: Caching Mechanism.
Developed by: Yehia Afesh

Backends: Redis when REDIS_URL is set (shared by every container and every instance), otherwise
an in-process dictionary with expiry (enough for one process on a laptop).

Invalidation uses a version number per namespace ("assets", "vulnerabilities"): every cached key
contains the current version, and a write increments it, so all older entries are ignored at once
and expire on their own. Responses carry X-Cache: HIT, MISS or BYPASS.

If Redis fails, caching is skipped for that request (BYPASS) and the service keeps answering from
the database, so the cache can never take a service down.
"""

import logging
import os
import threading
import time
from functools import wraps
from urllib.parse import urlencode

from flask import Response, request

logger = logging.getLogger("sidrms.cache")


class LocalBackend:
    """Thread-safe in-memory store with per-key expiry."""

    name = "local-memory"

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.data = {}
        self.lock = threading.Lock()

    def get(self, key):
        """Return the stored bytes or None if missing or expired."""
        with self.lock:
            item = self.data.get(key)
            if item is None:
                return None
            value, expires = item
            if expires is not None and expires <= self.clock():
                del self.data[key]
                return None
            return value

    def setex(self, key, ttl, value):
        """Store ``value`` for ``ttl`` seconds."""
        with self.lock:
            self.data[key] = (value, self.clock() + ttl)

    def incr(self, key):
        """Increment an integer counter and return its new value."""
        with self.lock:
            value = int(self.data.get(key, (0, None))[0]) + 1
            self.data[key] = (value, None)
            return value

    def flush(self):
        """Remove everything."""
        with self.lock:
            self.data.clear()


class RedisBackend:
    """Thin wrapper around a redis-py client."""

    name = "redis"

    def __init__(self, url):
        import redis

        self.client = redis.Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)

    def get(self, key):
        """Return the stored bytes or None."""
        return self.client.get(key)

    def setex(self, key, ttl, value):
        """Store ``value`` for ``ttl`` seconds."""
        self.client.setex(key, ttl, value)

    def incr(self, key):
        """Atomically increment a counter shared by every instance."""
        return int(self.client.incr(key))

    def flush(self):
        """Remove the SIDRMS keys only."""
        for key in self.client.scan_iter("sidrms:*"):
            self.client.delete(key)


class ResponseCache:
    """Caches whole JSON responses of GET endpoints, grouped in namespaces."""

    def __init__(self, backend=None, ttl=None, enabled=None):
        self.backend = backend or self._backend_from_environment()
        self.ttl = ttl if ttl is not None else int(os.getenv("CACHE_TTL_SECONDS", "60"))
        self.enabled = enabled if enabled is not None else os.getenv("CACHE_ENABLED", "true").lower() == "true"
        self.stats = {"hits": 0, "misses": 0, "bypasses": 0, "invalidations": 0}
        self.lock = threading.Lock()

    @staticmethod
    def _backend_from_environment():
        url = os.getenv("REDIS_URL")
        if url:
            try:
                return RedisBackend(url)
            except ImportError:
                logger.warning("redis package missing; using the in-memory cache")
        return LocalBackend()

    def _count(self, name):
        with self.lock:
            self.stats[name] += 1

    def version(self, namespace):
        """Return the current version number of a namespace."""
        value = self.backend.get(f"sidrms:{namespace}:version")
        return int(value) if value is not None else 0

    def key(self, namespace):
        """Build the cache key of the current request.

        The query values are URL-encoded, so ?name=a%26type%3DServer and ?name=a&type=Server get
        different keys (joining the raw values would give both the same key and mix up their results).
        """
        query = urlencode(sorted(request.args.items(multi=True)))
        return f"sidrms:{namespace}:v{self.version(namespace)}:{request.path}?{query}"

    def invalidate(self, *namespaces):
        """Make every cached response of the namespaces stale (called after a write)."""
        for namespace in namespaces:
            try:
                self.backend.incr(f"sidrms:{namespace}:version")
                self._count("invalidations")
            except Exception as exc:
                logger.warning("Cache invalidation of %s failed: %s", namespace, exc)

    def cached(self, namespace):
        """Decorator for GET views whose response only depends on the URL (place it under the auth decorator)."""

        def decorator(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                if not self.enabled:
                    return self._mark(view(*args, **kwargs), "BYPASS")
                try:
                    key = self.key(namespace)
                    stored = self.backend.get(key)
                except Exception as exc:
                    logger.warning("Cache read failed, answering from the database: %s", exc)
                    self._count("bypasses")
                    return self._mark(view(*args, **kwargs), "BYPASS")
                if stored is not None:
                    self._count("hits")
                    return Response(stored, status=200, mimetype="application/json", headers={"X-Cache": "HIT"})
                self._count("misses")
                result = view(*args, **kwargs)
                response, status = (result if isinstance(result, tuple) else (result, 200))
                if status == 200:
                    try:
                        self.backend.setex(key, self.ttl, response.get_data())
                    except Exception as exc:
                        logger.warning("Cache write failed: %s", exc)
                return self._mark((response, status), "MISS")

            return wrapper

        return decorator

    @staticmethod
    def _mark(result, state):
        response, status = (result if isinstance(result, tuple) else (result, 200))
        response.headers["X-Cache"] = state
        return response, status

    def describe(self):
        """Return the backend, settings and counters (for the cache statistics endpoints)."""
        with self.lock:
            stats = dict(self.stats)
        lookups = stats["hits"] + stats["misses"]
        stats["hit_ratio"] = round(stats["hits"] / lookups, 3) if lookups else None
        return {"backend": self.backend.name, "enabled": self.enabled, "ttl_seconds": self.ttl, **stats}


cache = ResponseCache()