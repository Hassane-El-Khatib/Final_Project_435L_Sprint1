"""Repeatable profiling workload for the Notification and Alert Management Service.

Developed by: Hassane El Khatib

Data set: 40,000 notifications over the last 60 days for the 8 seed users (about 70% read).
Workload: a user's inbox, the unread view, an administrator's searches, opening and reading
one notification.
"""

import random

from common.base_repository import BaseRepository
from services.notifications.models import Notification
from services.notifications.repository import NotificationRepository
from tools import profiling

SERVICE = "notifications"
REPEAT = 20
TYPES = ["Incident Assignment", "Security Alert", "System Notification", "Threat Alert", "Vulnerability Alert"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]


def seed(connection):
    """Insert 40,000 notifications."""
    rows = []
    for _ in range(40000):
        read = random.random() < 0.7
        age = f"-{random.randint(0, 86400)} minutes"
        rows.append((random.randint(1, 8), "Generated alert", "Profiling workload notification",
                     random.choice(TYPES), random.choice(SEVERITIES), "Read" if read else "Unread", age,
                     age if read else None))
    connection.executemany(
        "INSERT INTO notifications (user_id, title, message, notification_type, severity, status, created_at, "
        "read_at) VALUES (?, ?, ?, ?, ?, ?, datetime('now', 'localtime', ?), "
        "CASE WHEN ? IS NULL THEN NULL ELSE datetime('now', 'localtime') END)", rows)


def workload():
    """The requests sent on every pass."""
    return [
        ("inbox of one user", "GET", "/notifications/user/2", "analyst", None),
        ("unread notifications", "GET", "/notifications/user/2?status=Unread", "analyst", None),
        ("admin views a user's inbox", "GET", "/notifications/user/4", "admin", None),
        ("search critical threat alerts", "GET",
         "/notifications/search?notification_type=Threat Alert&severity=Critical", "admin", None),
        ("analyst searches own alerts", "GET", "/notifications/search?severity=High", "analyst", None),
        ("open one notification", "GET", "/notifications/2", "analyst", None),
        ("mark as read", "PUT", "/notifications/2/read", "analyst", None),
    ]


LINE_TARGETS = [(NotificationRepository, "get_for_user"), (NotificationRepository, "inbox"),
                (NotificationRepository, "unread_count"), (BaseRepository, "fetch_all"), (Notification, "from_row")]
MEMORY_TARGETS = [(NotificationRepository, "get_for_user"), (NotificationRepository, "inbox")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])
