"""Repeatable profiling of one service: timing, cProfile, line_profiler, memory_profiler and tracemalloc.

Each service has services/<name>/profiling/workload.py describing:
    SERVICE        the service name, e.g. "logs"
    seed(conn)     adds a large, deterministic data set to a fresh copy of the database
    workload()     list of (label, method, path, role, json_body) requests sent through the Flask test client
    LINE_TARGETS   [(owner, "attribute")] functions profiled line by line with line_profiler
    MEMORY_TARGETS [(owner, "attribute")] functions profiled line by line with memory_profiler

Usage:
    python -m services.<name>.profiling.workload --label before   (or after)
    python -m tools.profiling compare services/<name>/profiling/results

Inter-service HTTP calls (audit log, notifications, user lookups) are replaced by in-process stubs
so the measurements cover only the service's own code and the database, not the network.
"""

import argparse
import cProfile
import io
import json
import os
import platform
import pstats
import random
import sqlite3
import statistics
import sys
import tempfile
import time
import tracemalloc
from contextlib import contextmanager
from pathlib import Path

os.environ.setdefault("RATE_LIMIT_ENABLED", "false")

from common.auth import create_token  # noqa: E402
from common.db import Database  # noqa: E402
from database.init_db import build_database  # noqa: E402

ROLES = {
    "admin": (1, "admin", "Security Administrator"),
    "analyst": (2, "analyst1", "Security Analyst"),
    "employee": (4, "employee1", "Regular User"),
    "auditor": (6, "auditor1", "Auditor"),
}


def headers_for(role):
    """Return the Authorization header of a seeded account."""
    user_id, username, role_name = ROLES[role]
    return {"Authorization": f"Bearer {create_token(user_id, username, role_name)}"}


def stub_user_lookup(user_id):
    """Answer get_user from the profiling database instead of calling the Users service."""
    with Database.session() as connection:
        row = connection.execute("SELECT user_id, username, full_name, role, account_status FROM users "
                                 "WHERE user_id = ?", (user_id,)).fetchone()
    return dict(row) if row else None


def isolate_service(module):
    """Replace inter-service client functions imported by the service module."""
    for name in ("log_event", "notify", "notify_role"):
        if hasattr(module, name):
            setattr(module, name, lambda *args, **kwargs: None)
    if hasattr(module, "get_user"):
        module.get_user = stub_user_lookup
    import common.auth
    import common.clients

    common.auth.log_event = lambda *args, **kwargs: None
    common.clients.log_event = lambda *args, **kwargs: None


def prepare_database(spec, folder):
    """Build a seeded database and add the workload's bulk data; return its path and table sizes."""
    path = Path(folder) / "profiling.db"
    build_database(str(path), verbose=False)
    random.seed(435)
    connection = sqlite3.connect(path)
    try:
        spec.seed(connection)
        connection.commit()
        sizes = {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                 for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                                                    "AND name NOT LIKE 'sqlite_%' ORDER BY name")}
    finally:
        connection.close()
    Database.path = str(path)
    return path, sizes


def run_pass(client, requests_list, timings=None):
    """Send every workload request once and check that each one succeeded."""
    for label, method, path, role, body in requests_list:
        started = time.perf_counter()
        response = client.open(path, method=method, json=body, headers=headers_for(role) if role else {})
        elapsed = (time.perf_counter() - started) * 1000
        if response.status_code >= 400:
            raise RuntimeError(f"{label}: {method} {path} returned {response.status_code} {response.get_json()}")
        if timings is not None:
            timings.setdefault(label, []).append(elapsed)


@contextmanager
def wrapped(targets, wrapper):
    """Temporarily replace each (owner, attribute) target with wrapper(function).

    Targets that do not exist (for example a method added by an optimisation) are skipped, so the
    same workload file works before and after the change.
    """
    def get(owner, name):
        return owner[name] if isinstance(owner, dict) else getattr(owner, name)

    def put(owner, name, value):
        if isinstance(owner, dict):
            owner[name] = value
        else:
            setattr(owner, name, value)

    present = [(owner, name) for owner, name in targets
               if (name in owner if isinstance(owner, dict) else hasattr(owner, name))]
    originals = [(owner, name, get(owner, name)) for owner, name in present]
    try:
        for owner, name, function in originals:
            put(owner, name, wrapper(function))
        yield
    finally:
        for owner, name, function in originals:
            put(owner, name, function)


def environment(sizes, repeat):
    """Describe where and on what the measurements were taken."""
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "cpu_count": os.cpu_count(),
        "sqlite": sqlite3.sqlite_version,
        "repeat": repeat,
        "table_rows": sizes,
    }


def profile_service(spec, label, repeat):
    """Run all profilers on the workload and write the results next to the workload."""
    import line_profiler
    import memory_profiler

    results = Path(spec.__file__).resolve().parent / "results"
    results.mkdir(exist_ok=True)
    module = __import__(f"services.{spec.SERVICE}.app", fromlist=["app"])
    isolate_service(module)
    client = module.app.test_client()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        _, sizes = prepare_database(spec, folder)
        requests_list = spec.workload()
        run_pass(client, requests_list)

        timings = {}
        for _ in range(repeat):
            run_pass(client, requests_list, timings)

        profiler = cProfile.Profile()
        profiler.enable()
        for _ in range(repeat):
            run_pass(client, requests_list)
        profiler.disable()
        profiler.dump_stats(results / f"{label}_cpu.prof")
        cpu_text = io.StringIO()
        stats = pstats.Stats(profiler, stream=cpu_text).strip_dirs()
        cpu_text.write("=== Top 25 functions by cumulative time ===\n")
        stats.sort_stats("cumulative").print_stats(25)
        cpu_text.write("\n=== Top 15 functions by own (total) time ===\n")
        stats.sort_stats("tottime").print_stats(15)
        total_calls, total_time = stats.total_calls, stats.total_tt

        line_prof = line_profiler.LineProfiler()
        with wrapped(spec.LINE_TARGETS, line_prof):
            for _ in range(repeat):
                run_pass(client, requests_list)
        line_text = io.StringIO()
        line_prof.print_stats(stream=line_text, output_unit=1e-3, stripzeros=True)

        tracemalloc.start()
        run_pass(client, requests_list)
        _, traced_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        rss = memory_profiler.memory_usage((run_pass, (client, requests_list)), interval=0.005, max_usage=False)
        memory_lines = io.StringIO()
        memory_prof = memory_profiler.LineProfiler(backend="psutil")
        with wrapped(spec.MEMORY_TARGETS, memory_prof):
            run_pass(client, requests_list)
        memory_profiler.show_results(memory_prof, stream=memory_lines, precision=3)

    summary = {
        "label": label,
        "service": spec.SERVICE,
        "environment": environment(sizes, repeat),
        "requests": {
            name: {"mean_ms": round(statistics.mean(values), 3), "median_ms": round(statistics.median(values), 3),
                   "p95_ms": round(sorted(values)[max(0, int(len(values) * 0.95) - 1)], 3),
                   "samples": len(values)}
            for name, values in timings.items()
        },
        "cprofile": {"function_calls": total_calls, "seconds": round(total_time, 4)},
        "memory": {"tracemalloc_peak_kib": round(traced_peak / 1024, 1),
                   "rss_start_mib": round(rss[0], 2), "rss_peak_mib": round(max(rss), 2),
                   "rss_growth_mib": round(max(rss) - rss[0], 2)},
    }
    (results / f"{label}_summary.json").write_text(json.dumps(summary, indent=2))
    (results / f"{label}_cpu.txt").write_text(header(summary, "cProfile") + cpu_text.getvalue())
    (results / f"{label}_line.txt").write_text(header(summary, "line_profiler") + line_text.getvalue())
    (results / f"{label}_memory.txt").write_text(
        header(summary, "memory_profiler and tracemalloc")
        + f"tracemalloc peak for one pass : {summary['memory']['tracemalloc_peak_kib']} KiB\n"
        + f"RSS at start / peak (MiB)     : {summary['memory']['rss_start_mib']} / "
        f"{summary['memory']['rss_peak_mib']}\n\n"
        + memory_lines.getvalue())
    print_summary(summary, results)
    return summary


def header(summary, tool):
    """Common header for every result file."""
    env = summary["environment"]
    lines = [f"Service: {summary['service']}   Label: {summary['label']}   Tool: {tool}",
             f"Python {env['python']} on {env['platform']} ({env['cpu_count']} CPUs), SQLite {env['sqlite']}",
             f"Workload repeated {env['repeat']} times; table sizes: "
             + ", ".join(f"{k}={v}" for k, v in env["table_rows"].items() if v), "", ""]
    return "\n".join(lines)


def print_summary(summary, results):
    """Print the timing table of one run."""
    print(f"\n{summary['service']} profiling ({summary['label']}) - results in {results}")
    print(f"{'request':<38}{'mean ms':>10}{'median ms':>11}{'p95 ms':>9}")
    for name, values in summary["requests"].items():
        print(f"{name:<38}{values['mean_ms']:>10.3f}{values['median_ms']:>11.3f}{values['p95_ms']:>9.3f}")
    print(f"cProfile: {summary['cprofile']['function_calls']} calls in {summary['cprofile']['seconds']} s")
    print(f"Memory: tracemalloc peak {summary['memory']['tracemalloc_peak_kib']} KiB, "
          f"RSS peak {summary['memory']['rss_peak_mib']} MiB")


def compare(results_dir):
    """Print and save the before/after comparison of a service."""
    results = Path(results_dir)
    before = json.loads((results / "before_summary.json").read_text())
    after = json.loads((results / "after_summary.json").read_text())
    lines = [f"Before/after comparison for the {before['service']} service",
             f"Same workload, repeated {before['environment']['repeat']} times, same data set.", "",
             f"{'request':<38}{'before ms':>11}{'after ms':>10}{'change':>9}"]
    for name, old in before["requests"].items():
        new = after["requests"].get(name)
        if new:
            change = (new["mean_ms"] - old["mean_ms"]) / old["mean_ms"] * 100
            lines.append(f"{name:<38}{old['mean_ms']:>11.3f}{new['mean_ms']:>10.3f}{change:>8.1f}%")
    old_cpu, new_cpu = before["cprofile"], after["cprofile"]
    lines += ["",
              f"cProfile function calls : {old_cpu['function_calls']} -> {new_cpu['function_calls']} "
              f"({(new_cpu['function_calls'] - old_cpu['function_calls']) / old_cpu['function_calls'] * 100:.1f}%)",
              f"cProfile total time (s) : {old_cpu['seconds']} -> {new_cpu['seconds']}",
              f"tracemalloc peak (KiB)  : {before['memory']['tracemalloc_peak_kib']} -> "
              f"{after['memory']['tracemalloc_peak_kib']}",
              f"RSS peak (MiB)          : {before['memory']['rss_peak_mib']} -> {after['memory']['rss_peak_mib']}"]
    text = "\n".join(lines)
    (results / "comparison.txt").write_text(text + "\n")
    print(text)


def main(spec=None):
    """Command-line entry point used by each workload.py and by "python -m tools.profiling compare"."""
    if spec is None:
        if len(sys.argv) == 3 and sys.argv[1] == "compare":
            compare(sys.argv[2])
            return
        sys.exit("Usage: python -m tools.profiling compare services/<name>/profiling/results")
    parser = argparse.ArgumentParser(description=f"Profile the {spec.SERVICE} service")
    parser.add_argument("--label", choices=["before", "after"], default="before")
    parser.add_argument("--repeat", type=int, default=getattr(spec, "REPEAT", 20))
    args = parser.parse_args()
    profile_service(spec, args.label, args.repeat)


if __name__ == "__main__":
    main()
