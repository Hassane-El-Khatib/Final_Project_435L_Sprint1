"""Justify the indexes of migration 011 with query plans and timings.

Professional enhancement: Database Indexing.
Developed by: Yehia Afesh

Two identical databases are built (same seed, 20,000 assets, 100,000 incidents, 100,000 vulnerabilities).
The first has every index except those of migration 011; the second has them all. ANALYZE is not run,
because the services' database never runs it either, so the plans are the ones the services really get.
For each query that the services really run, the script prints SQLite's plan (EXPLAIN QUERY PLAN), whether
the plan changed (an index is used), and the median time of 50 alternating executions in both databases;
then it measures the extra cost the indexes add to inserts.

Usage: python -m database.benchmarks.index_benchmark
"""

import random
import re
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path

from database.init_db import MIGRATIONS_DIR, build_database
from services.assets.repository import SELECT_WITH_OWNER
from services.incidents.repository import SELECT_DETAILS
from services.vulnerabilities.repository import SELECT_WITH_ASSET

MIGRATION = MIGRATIONS_DIR / "011_search_indexes.sql"
RUNS = 50
SEVERITIES = ["Low", "Medium", "High", "Critical"]
STATUSES = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]
VULN_STATUSES = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]

QUERIES = [
    ("incidents by status only (GET /incidents?status=Open)",
     f"{SELECT_DETAILS} WHERE incidents.status = ? ORDER BY incidents.created_at DESC, incidents.incident_id DESC",
     ("Open",)),
    ("incidents by severity only (GET /incidents?severity=Critical)",
     f"{SELECT_DETAILS} WHERE incidents.severity = ? ORDER BY incidents.created_at DESC, incidents.incident_id DESC",
     ("Critical",)),
    ("incidents by status and severity (Open + Critical)",
     f"{SELECT_DETAILS} WHERE incidents.status = ? AND incidents.severity = ? "
     "ORDER BY incidents.created_at DESC, incidents.incident_id DESC", ("Open", "Critical")),
    ("vulnerabilities by status (GET /vulnerabilities?status=Open)",
     f"{SELECT_WITH_ASSET} WHERE vulnerabilities.status = ? ORDER BY vulnerabilities.vulnerability_id", ("Open",)),
    ("vulnerabilities by severity and status (search)",
     f"{SELECT_WITH_ASSET} WHERE vulnerabilities.severity = ? AND vulnerabilities.status = ? "
     "ORDER BY vulnerabilities.vulnerability_id", ("Critical", "Open")),
    ("assets by criticality and type (search)",
     f"{SELECT_WITH_OWNER} WHERE assets.criticality = ? AND assets.asset_type = ? ORDER BY assets.asset_id",
     ("Critical", "Database")),
    ("assets by IP address (search)", f"{SELECT_WITH_OWNER} WHERE assets.ip_address = ? ORDER BY assets.asset_id",
     ("10.0.39.16",)),
    ("assets by department (search, case-insensitive)",
     f"{SELECT_WITH_OWNER} WHERE LOWER(assets.department) = LOWER(?) ORDER BY assets.asset_id", ("finance",)),
    ("assets by status (GET /assets?status=Inactive)",
     f"{SELECT_WITH_OWNER} WHERE assets.status = ? ORDER BY assets.asset_id", ("Inactive",)),
]


def fill(connection):
    """Insert the same large data set into a database."""
    random.seed(435)
    connection.executemany(
        "INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department, criticality, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(f"ASSET-{n}", random.choice(["Server", "Workstation", "Database", "Application"]),
          f"10.{n // 65536}.{n // 256 % 256}.{n % 256}", random.randint(1, 6),
          random.choice(["IT", "Finance", "Sales", "Operations", "Human Resources", "Legal"]),
          random.choice(SEVERITIES), random.choice(["Active"] * 8 + ["Inactive", "Under Maintenance"]))
         for n in range(20000)])
    connection.executemany(
        "INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status, created_at) "
        "VALUES ('Generated', 'Generated incident', 'Malware', ?, 4, ?, ?, datetime('now', ?))",
        [(random.choices(SEVERITIES, [50, 30, 15, 5])[0], random.randint(1, 20000),
          random.choices(STATUSES, [10, 10, 10, 20, 50])[0], f"-{random.randint(0, 500000)} minutes")
         for _ in range(100000)])
    connection.executemany(
        "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, asset_id, discovery_source, "
        "status) VALUES ('Generated', 'Generated vulnerability', ?, 5.0, ?, ?, 'Scan', ?)",
        [(f"CVE-2024-{100000 + n}", random.choices(SEVERITIES, [40, 35, 20, 5])[0], random.randint(1, 20000),
          random.choices(VULN_STATUSES, [10, 5, 10, 25, 50])[0]) for n in range(100000)])
    connection.commit()


def index_names():
    """Return the index names created by migration 011."""
    return re.findall(r"CREATE INDEX (\w+)", MIGRATION.read_text())


def plan(connection, sql, params):
    """Return SQLite's query plan as one readable line."""
    rows = connection.execute(f"EXPLAIN QUERY PLAN {sql}", params).fetchall()
    return "; ".join(row[3] for row in rows if "LEFT-JOIN" not in row[3])


def timing(without, with_index, sql, params):
    """Return the median time in milliseconds of RUNS executions in each database, and the row count.

    The two databases are measured alternately so that background load affects both equally.
    """
    before, after = [], []
    rows = 0
    for _ in range(RUNS):
        for connection, samples in ((without, before), (with_index, after)):
            started = time.perf_counter()
            rows = len(connection.execute(sql, params).fetchall())
            samples.append((time.perf_counter() - started) * 1000)
    return statistics.median(before), statistics.median(after), rows


def insert_rows():
    """Realistic rows to insert: random severities, statuses, types and addresses, like real data."""
    rng = random.Random(4350)
    incidents = [(rng.choice(SEVERITIES), rng.randint(1, 20000), rng.choice(STATUSES),
                  f"-{rng.randint(0, 500000)} minutes") for _ in range(1000)]
    assets = [(f"BENCH-{n}", rng.choice(["Server", "Workstation", "Database", "Application"]),
               f"172.{rng.randint(16, 31)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}", rng.choice(SEVERITIES))
              for n in range(1000)]
    vulnerabilities = [(f"CVE-2025-{100000 + n}", rng.choice(SEVERITIES), rng.randint(1, 20000),
                        rng.choice(VULN_STATUSES)) for n in range(1000)]
    return incidents, assets, vulnerabilities


def insert_once(connection, rows):
    """Insert the rows inside a savepoint, roll them back, and return the time in milliseconds."""
    incidents, assets, vulnerabilities = rows
    connection.execute("SAVEPOINT bench")
    started = time.perf_counter()
    connection.executemany(
        "INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status, created_at) "
        "VALUES ('Bench', 'Benchmark incident', 'Other', ?, 4, ?, ?, datetime('now', ?))", incidents)
    connection.executemany(
        "INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department, criticality) "
        "VALUES (?, ?, ?, 1, 'IT', ?)", assets)
    connection.executemany(
        "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, asset_id, discovery_source, "
        "status) VALUES ('Bench', 'Benchmark vulnerability', ?, 5.0, ?, ?, 'Scan', ?)", vulnerabilities)
    elapsed = (time.perf_counter() - started) * 1000
    connection.execute("ROLLBACK TO bench")
    connection.execute("RELEASE bench")
    return elapsed


def insert_cost(without, with_index):
    """Return the median time in milliseconds to insert 1,000 incidents, assets and vulnerabilities in each database.

    Like the queries, the two databases are measured alternately so that background load affects both equally.
    """
    rows = insert_rows()
    before, after = [], []
    for _ in range(31):
        before.append(insert_once(without, rows))
        after.append(insert_once(with_index, rows))
    return statistics.median(before), statistics.median(after)


def main():
    """Build both databases, compare plans and timings, and save the report."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        without_path, with_path = Path(folder) / "without.db", Path(folder) / "with.db"
        for path in (without_path, with_path):
            build_database(str(path), verbose=False)
        without, with_index = sqlite3.connect(without_path), sqlite3.connect(with_path)
        for name in index_names():
            without.execute(f"DROP INDEX {name}")
        for connection in (without, with_index):
            fill(connection)

        lines = ["Database indexing benchmark (migration 011_search_indexes.sql)",
                 f"SQLite {sqlite3.sqlite_version}; 20,000 assets, 100,000 incidents, 100,000 vulnerabilities; "
                 f"median of {RUNS} alternating runs", ""]
        summary = [f"{'query':<62}{'rows':>6}{'before ms':>11}{'after ms':>10}{'speed-up':>10}  index used?"]
        for label, sql, params in QUERIES:
            before_ms, after_ms, rows = timing(without, with_index, sql, params)
            plan_before, plan_after = plan(without, sql, params), plan(with_index, sql, params)
            used = "yes" if plan_before != plan_after else "no - same plan, difference is noise"
            summary.append(f"{label:<62}{rows:>6}{before_ms:>11.2f}{after_ms:>10.2f}"
                           f"{before_ms / after_ms:>9.1f}x  {used}")
            lines += [label, f"  plan without index: {plan_before}", f"  plan with index   : {plan_after}", ""]
        write_before, write_after = insert_cost(without, with_index)
        summary += ["", f"Write cost: inserting 1,000 incidents, 1,000 assets and 1,000 vulnerabilities takes "
                        f"{write_before:.1f} ms without "
                        f"and {write_after:.1f} ms with the indexes "
                        f"({(write_after - write_before) / write_before * 100:+.0f}%)."]
        without.close()
        with_index.close()

    text = "\n".join(lines[:3] + summary + ["", "Query plans", "-----------", ""] + lines[3:])
    results = Path(__file__).resolve().parent / "results"
    results.mkdir(exist_ok=True)
    (results / "index_benchmark.txt").write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()