"""Repeatable profiling workload for the Users and Identity Management Service.

Developed by: Hassane El Khatib

Data set: the 8 seed accounts plus 20,000 generated accounts (realistic bcrypt-length hashes).
Workload: the administrator and auditor listings, a role filter, a username lookup, an internal
lookup used by other services, a profile update and one password login.
"""

import random

from common.base_repository import BaseRepository
from services.users.models import User
from services.users.repository import UserRepository
from tools import profiling

SERVICE = "users"
REPEAT = 20
DEPARTMENTS = ["IT Security", "SOC", "Finance", "Human Resources", "Sales", "Marketing", "Compliance"]
ROLES = ["Regular User"] * 8 + ["Security Analyst", "Auditor"]
FAKE_HASH = "$2b$12$" + "x" * 53


def seed(connection):
    """Insert 20,000 additional accounts."""
    rows = [(f"Generated User {n}", f"user{n:05d}", f"user{n:05d}@sidrms.com", FAKE_HASH,
             random.choice(DEPARTMENTS), random.choice(ROLES), random.choice(["Active"] * 9 + ["Inactive"]))
            for n in range(1, 20001)]
    connection.executemany("INSERT INTO users (full_name, username, email, password_hash, department, role, "
                           "account_status) VALUES (?, ?, ?, ?, ?, ?, ?)", rows)


def workload():
    """The requests sent on every pass."""
    return [
        ("list all users", "GET", "/users", "admin", None),
        ("list users by role", "GET", "/users?role=Security Analyst", "auditor", None),
        ("list active users", "GET", "/users?account_status=Active", "auditor", None),
        ("user by username", "GET", "/users/user12345", "admin", None),
        ("update own profile", "PUT", "/users/4", "employee", {"department": random.choice(DEPARTMENTS)}),
        ("internal lookup", "GET", "/internal/users/2", "admin", None),
        ("password login (bcrypt)", "POST", "/users/login", None, {"username": "analyst1", "password": "Analyst@1234"}),
    ]


LINE_TARGETS = [(UserRepository, "search"), (UserRepository, "list_public"), (BaseRepository, "fetch_all"),
                (User, "from_row"), (User, "to_dict")]
MEMORY_TARGETS = [(UserRepository, "search"), (UserRepository, "list_public")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])
