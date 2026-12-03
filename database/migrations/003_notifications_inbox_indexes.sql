-- Sprint II optimisation of the notifications service (Hassane El Khatib)
-- A user's inbox is read newest first; the composite index returns it in that order without a sort.
-- The partial index only contains unread rows, so counting them does not touch read notifications.
CREATE INDEX idx_notifications_user_created ON notifications(user_id, created_at, notification_id);
CREATE INDEX idx_notifications_unread ON notifications(user_id) WHERE status = 'Unread';
