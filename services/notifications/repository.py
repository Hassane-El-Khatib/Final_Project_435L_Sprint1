"""Data access for the notifications table."""

from common.base_repository import BaseRepository
from common.db import Database
from services.notifications.models import Notification

NEWEST_FIRST = "created_at DESC, notification_id DESC"
COLUMNS = ("notification_id", "user_id", "title", "message", "notification_type", "severity", "status",
           "created_at", "read_at")


class NotificationRepository(BaseRepository):
    """Queries on the notifications table."""

    table = "notifications"
    id_column = "notification_id"
    columns = ("user_id", "title", "message", "notification_type", "severity", "status", "read_at")
    model = Notification

    def get_for_user(self, user_id, status=None):
        """Return a user's notifications newest first, optionally only one status."""
        exact = {"user_id": user_id}
        if status:
            exact["status"] = status
        return self.search(exact=exact, order_by=NEWEST_FIRST)

    def unread_count(self, user_id):
        """Return how many unread notifications the user has."""
        sql = "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND status = 'Unread'"
        return self.fetch_value(sql, (user_id,))

    def mark_read(self, notification_id):
        """Set the status to Read and store the current local time as read_at."""
        now = self.fetch_value("SELECT datetime('now', 'localtime')")
        self.update(notification_id, {"status": "Read", "read_at": now})

    def user_exists(self, user_id):
        """Return True if the user exists in the shared users table."""
        return self.fetch_value("SELECT 1 FROM users WHERE user_id = ?", (user_id,)) is not None

    def inbox(self, user_id, status=None):
        """Return (notifications, unread_count) of a user in one connection, or (None, 0) if the user does not exist.

        Sprint II optimisation: the existence check, the unread count and the newest-first list used to
        open three connections and build a Notification object per row. They now share one connection,
        the list is read as plain tuples, and migration 003 lets SQLite read the rows already in
        newest-first order from an index instead of sorting them.
        """
        with Database.session() as connection:
            if connection.execute("SELECT 1 FROM users WHERE user_id = ?", (user_id,)).fetchone() is None:
                return None, 0
            unread = connection.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND status = 'Unread'",
                                        (user_id,)).fetchone()[0]
            sql = f"SELECT {', '.join(COLUMNS)} FROM notifications WHERE user_id = ?"
            params = [user_id]
            if status:
                sql += " AND status = ?"
                params.append(status)
            cursor = connection.execute(f"{sql} ORDER BY {NEWEST_FIRST}", params)
            cursor.row_factory = None
            return [dict(zip(COLUMNS, row)) for row in cursor], unread
