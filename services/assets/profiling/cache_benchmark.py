"""Measure response times with and without the cache (professional enhancement: Caching Mechanism).

Developed by: Yehia Afesh

Uses the same 5,000-asset / 20,000-incident / 20,000-vulnerability data set as workload.py.
For every URL it measures 30 cache misses (the cache is invalidated before each one) and 30 hits.

Usage: python -m services.assets.profiling.cache_benchmark
"""

import statistics
import tempfile
import time
from pathlib import Path

from common.cache import LocalBackend, cache
from services.assets.profiling import workload
from tools import profiling

URLS = [
    ("asset detail", "/assets/1200", "analyst"),
    ("search by department", "/assets/search?department=finance&criticality=Critical", "analyst"),
    ("list inactive assets", "/assets?status=Inactive", "admin"),
    ("vulnerabilities of an asset", "/vulnerabilities/search?asset_id=3", "analyst"),
]
SAMPLES = 30


def measure(client, path, role):
    """Return the response time in milliseconds and the X-Cache header of one request."""
    started = time.perf_counter()
    response = client.get(path, headers=profiling.headers_for(role))
    elapsed = (time.perf_counter() - started) * 1000
    assert response.status_code == 200, response.get_json()
    return elapsed, response.headers.get("X-Cache")


def main():
    """Run the benchmark and write results/cache_benchmark.txt."""
    from services.assets import app as assets_app
    from services.vulnerabilities import app as vulnerabilities_app

    profiling.isolate_service(assets_app)
    profiling.isolate_service(vulnerabilities_app)
    cache.backend, cache.enabled = LocalBackend(), True
    lines = ["Cache benchmark (assets and vulnerabilities services)",
             f"Backend: {cache.backend.name}, TTL {cache.ttl} s, {SAMPLES} misses and {SAMPLES} hits per URL", "",
             f"{'request':<30}{'miss ms':>10}{'hit ms':>10}{'faster':>9}"]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        _, sizes = profiling.prepare_database(workload, folder)
        for label, path, role in URLS:
            client = (vulnerabilities_app if path.startswith("/vulnerabilities") else assets_app).app.test_client()
            misses, hits = [], []
            for _ in range(SAMPLES):
                cache.invalidate("assets", "vulnerabilities")
                elapsed, state = measure(client, path, role)
                assert state == "MISS"
                misses.append(elapsed)
                elapsed, state = measure(client, path, role)
                assert state == "HIT"
                hits.append(elapsed)
            miss, hit = statistics.mean(misses), statistics.mean(hits)
            lines.append(f"{label:<30}{miss:>10.3f}{hit:>10.3f}{miss / hit:>8.1f}x")
    lines += ["", "Table sizes: " + ", ".join(f"{k}={v}" for k, v in sizes.items() if v),
              f"Counters: {cache.describe()}"]
    text = "\n".join(lines)
    results = Path(__file__).resolve().parent / "results"
    results.mkdir(exist_ok=True)
    (results / "cache_benchmark.txt").write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()