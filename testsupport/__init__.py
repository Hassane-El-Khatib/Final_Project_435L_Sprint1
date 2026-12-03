"""Helpers shared by the service test suites (not part of any service)."""

from common.db import Database

ACCOUNTS = {
    "admin": (1, "admin", "Security Administrator"),
    "analyst": (2, "analyst1", "Security Analyst"),
    "analyst2": (3, "analyst2", "Security Analyst"),
    "employee": (4, "employee1", "Regular User"),
    "employee2": (5, "employee2", "Regular User"),
    "auditor": (6, "auditor1", "Auditor"),
}


class CallRecorder:
    """Stands in for an inter-service client function and remembers every call."""

    def __init__(self, result=None):
        self.calls = []
        self.result = result

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.result

    def actions(self):
        """Return the audit actions recorded through a log_event stub."""
        return [args[1] for args, _ in self.calls]


def stub_clients(monkeypatch, module, audit_recorder, **results):
    """Replace the client functions imported by a service module with recorders."""
    stubs = {"log_event": audit_recorder}
    for name in ("notify", "notify_role", "get_user", "get_users_by_role"):
        if hasattr(module, name):
            stubs[name] = CallRecorder(results.get(name))
            monkeypatch.setattr(module, name, stubs[name])
    if hasattr(module, "log_event"):
        monkeypatch.setattr(module, "log_event", audit_recorder)
    return stubs


def db_user_lookup(user_id):
    """Stand-in for common.clients.get_user that reads the test database directly."""
    with Database.session() as connection:
        row = connection.execute(
            "SELECT user_id, username, full_name, role, account_status FROM users WHERE user_id = ?", (user_id,)
        ).fetchone()
    return dict(row) if row else None
