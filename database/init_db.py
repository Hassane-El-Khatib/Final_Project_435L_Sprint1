"""Build the shared SQLite database from schema.sql, the seed users, seed.sql and the migrations.

Usage:
    python -m database.init_db --reset        delete and rebuild the database
    python -m database.init_db --if-missing   build it only if it does not exist, otherwise apply new migrations
    python -m database.init_db --migrate      apply the migrations that were not applied yet
"""

import sqlite3
import sys
from pathlib import Path

from common.auth import hash_password
from common.config import DB_PATH

DATABASE_DIR = Path(__file__).resolve().parent
MIGRATIONS_DIR = DATABASE_DIR / "migrations"

SEED_USERS = [
    (1, "Rana Khoury", "admin", "admin@sidrms.com", "Admin@1234", "IT Security", "Security Administrator", "Active"),
    (2, "Omar Saleh", "analyst1", "analyst1@sidrms.com", "Analyst@1234", "SOC", "Security Analyst", "Active"),
    (3, "Maya Nasser", "analyst2", "analyst2@sidrms.com", "Analyst@1234", "SOC", "Security Analyst", "Active"),
    (4, "Ali Hamdan", "employee1", "employee1@sidrms.com", "Employee@1234", "Human Resources", "Regular User", "Active"),
    (5, "Lara Fares", "employee2", "employee2@sidrms.com", "Employee@1234", "Finance", "Regular User", "Active"),
    (6, "Sami Daher", "auditor1", "auditor1@sidrms.com", "Auditor@1234", "Compliance", "Auditor", "Active"),
    (7, "Hadi Mansour", "suspended1", "suspended1@sidrms.com", "Employee@1234", "Marketing", "Regular User", "Suspended"),
    (8, "Nour Zein", "inactive1", "inactive1@sidrms.com", "Employee@1234", "Sales", "Regular User", "Inactive"),
]


def remove_database(path):
    """Delete the database file and its WAL side files."""
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(path) + suffix)
        if candidate.exists():
            candidate.unlink()


def insert_seed_users(connection):
    """Insert the fixed test accounts with bcrypt-hashed passwords."""
    connection.executemany(
        "INSERT INTO users (user_id, full_name, username, email, password_hash, department, role, account_status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [(uid, name, user, mail, hash_password(pw), dept, role, status)
         for uid, name, user, mail, pw, dept, role, status in SEED_USERS],
    )


def apply_migrations(connection, verbose=True):
    """Run every database/migrations/*.sql file that was not applied yet, in name order."""
    connection.execute("CREATE TABLE IF NOT EXISTS schema_migrations ("
                       "name TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')))")
    applied = {row[0] for row in connection.execute("SELECT name FROM schema_migrations")}
    for migration in sorted(MIGRATIONS_DIR.glob("*.sql")):
        if migration.name in applied:
            continue
        connection.executescript(migration.read_text())
        connection.execute("INSERT INTO schema_migrations (name) VALUES (?)", (migration.name,))
        if verbose:
            print(f"  applied migration {migration.name}")
    connection.commit()


def build_database(path, verbose=True):
    """Create a new database at ``path`` with the schema, seed data and migrations."""
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript((DATABASE_DIR / "schema.sql").read_text())
        insert_seed_users(connection)
        connection.executescript((DATABASE_DIR / "seed.sql").read_text())
        connection.commit()
        apply_migrations(connection, verbose)
        if verbose:
            print_summary(connection, path)
    finally:
        connection.close()


def print_summary(connection, path):
    """Print the number of rows in every table."""
    tables = connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    print(f"Database ready: {path}")
    for (table,) in tables:
        count = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        print(f"  {table:<22}{count:>5} rows")


def migrate_existing(path):
    """Apply pending migrations to an existing database."""
    connection = sqlite3.connect(path)
    try:
        apply_migrations(connection)
        print(f"Database up to date: {path}")
    finally:
        connection.close()


def main():
    """Create, rebuild or migrate the database depending on the command-line flag."""
    exists = Path(DB_PATH).exists()
    if "--migrate" in sys.argv or ("--if-missing" in sys.argv and exists):
        if not exists:
            sys.exit("Database does not exist. Run python -m database.init_db first.")
        migrate_existing(DB_PATH)
        return
    if exists:
        if "--reset" not in sys.argv:
            sys.exit("Database already exists. Run with --reset to rebuild it or --migrate to update it.")
        remove_database(DB_PATH)
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    build_database(DB_PATH)


if __name__ == "__main__":
    main()
