"""Simulate a database outage to demonstrate HTTP 503 responses and readiness checks.

Usage:
    python -m tools.db_outage start   take the database offline (the file is renamed)
    python -m tools.db_outage stop    bring it back
    python -m tools.db_outage status
"""

import sys
from pathlib import Path

from common.config import DB_PATH

SUFFIXES = ("", "-wal", "-shm")
OFFLINE = ".offline"


def move(source_suffix, target_suffix):
    """Rename the database file and its WAL side files."""
    moved = 0
    for suffix in SUFFIXES:
        source = Path(DB_PATH + suffix + source_suffix)
        if source.exists():
            source.rename(DB_PATH + suffix + target_suffix)
            moved += 1
    return moved


def main():
    """Start, stop or report the simulated outage."""
    command = sys.argv[1] if len(sys.argv) > 1 else "status"
    if command == "start":
        if not move("", OFFLINE):
            sys.exit(f"No database found at {DB_PATH}")
        print(f"Database is now OFFLINE ({DB_PATH} renamed to *{OFFLINE})")
    elif command == "stop":
        if not move(OFFLINE, ""):
            sys.exit("The database was not offline")
        print(f"Database is back ONLINE at {DB_PATH}")
    else:
        state = "OFFLINE" if Path(DB_PATH + OFFLINE).exists() else "ONLINE"
        print(f"Database is {state}: {DB_PATH}")


if __name__ == "__main__":
    main()
