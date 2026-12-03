"""SQLite connection handling for the shared SIDRMS database."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from common.config import DB_PATH, DB_TIMEOUT_SECONDS
from common.errors import ServiceUnavailableError

UNAVAILABLE_MARKERS = ("unable to open database", "database is locked", "disk i/o error", "readonly database")


def is_unavailable_error(exc):
    """Return True if a SQLite error means the database cannot be reached right now."""
    return isinstance(exc, sqlite3.OperationalError) and any(
        marker in str(exc).lower() for marker in UNAVAILABLE_MARKERS
    )


class Database:
    """Opens connections to the shared database with foreign keys enforced.

    The file is opened in read-write mode only, so a missing database is reported as
    unavailable (HTTP 503) instead of being silently recreated empty.
    """

    path = DB_PATH
    timeout = DB_TIMEOUT_SECONDS

    @classmethod
    def connect(cls):
        """Return a new connection whose rows behave like dictionaries."""
        uri = f"{Path(cls.path).resolve().as_uri()}?mode=rw"
        try:
            connection = sqlite3.connect(uri, uri=True, timeout=cls.timeout)
        except sqlite3.OperationalError as exc:
            raise ServiceUnavailableError("Database is temporarily unavailable, please retry later") from exc
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @classmethod
    @contextmanager
    def session(cls):
        """Yield a connection, commit on success, roll back on error and always close it."""
        connection = cls.connect()
        try:
            yield connection
            connection.commit()
        except sqlite3.OperationalError as exc:
            connection.rollback()
            if is_unavailable_error(exc):
                raise ServiceUnavailableError("Database is temporarily unavailable, please retry later") from exc
            raise
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @classmethod
    def ping(cls):
        """Return None if the database answers a trivial query, otherwise a short reason."""
        try:
            with cls.session() as connection:
                connection.execute("SELECT 1 FROM users LIMIT 1").fetchone()
            return None
        except ServiceUnavailableError:
            return "database file is missing, locked or unreadable"
        except sqlite3.Error as exc:
            return f"database error: {exc.__class__.__name__}"
