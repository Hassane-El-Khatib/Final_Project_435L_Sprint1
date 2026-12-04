"""Repeatable profiling workload for the Security Playbook and Response Automation Service.

Developed by: Abdul Rahman Habbal

Data set: 300 generated playbooks, each with 40 response actions and 4 history entries per action
(12,000 actions and 48,000 history rows in total).
Workload: analysts opening playbooks (with every action and its history), the filtered playbook list,
and one action status update.
"""

import random

from common.base_repository import BaseRepository
from services.playbooks.repository import ActionHistoryRepository, ActionRepository, PlaybookRepository
from tools import profiling

SERVICE = "playbooks"
REPEAT = 20
CATEGORIES = ["Malware", "Unauthorized Access", "Phishing", "Data Leakage", "Account Compromise"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]


def seed(connection):
    """Insert 300 playbooks with 40 actions each and 4 history rows per action."""
    connection.executemany(
        "INSERT INTO playbooks (name, description, incident_category, severity, created_by) VALUES (?, ?, ?, ?, 1)",
        [(f"Generated playbook {n}", "Profiling workload playbook", random.choice(CATEGORIES),
          random.choice(SEVERITIES)) for n in range(300)])
    playbook_ids = [row[0] for row in connection.execute("SELECT playbook_id FROM playbooks WHERE playbook_id > 2")]
    connection.executemany(
        "INSERT INTO response_actions (playbook_id, description, step_number, status, assigned_user_id) "
        "VALUES (?, ?, ?, 'Pending', ?)",
        [(playbook_id, f"Generated step {step}", step, random.choice([2, 3])) for playbook_id in playbook_ids
         for step in range(1, 41)])
    action_ids = [row[0] for row in connection.execute("SELECT action_id FROM response_actions WHERE action_id > 9")]
    connection.executemany(
        "INSERT INTO action_history (action_id, old_status, new_status, old_assignee, new_assignee, changed_by) "
        "VALUES (?, 'Pending', 'Pending', 2, 3, 1)", [(action_id,) for action_id in action_ids for _ in range(4)])


def workload():
    """The requests sent on every pass."""
    opens = [("open playbook (40 steps)", "GET", f"/playbooks/{playbook_id}", "analyst", None)
             for playbook_id in (10, 120, 250)]
    return opens + [
        ("open seed playbook", "GET", "/playbooks/1", "auditor", None),
        ("list critical playbooks", "GET", "/playbooks?severity=Critical", "admin", None),
        ("reassign an action", "PUT", "/actions/400/status", "analyst",
         {"assigned_user_id": random.choice([2, 3])}),
    ]


LINE_TARGETS = [(ActionHistoryRepository, "for_action"), (ActionHistoryRepository, "for_playbook"),
                (ActionRepository, "for_playbook"), (PlaybookRepository, "get_details"), (BaseRepository, "fetch_all")]
MEMORY_TARGETS = [(ActionRepository, "for_playbook"), (ActionHistoryRepository, "for_playbook")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])
