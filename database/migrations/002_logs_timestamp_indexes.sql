-- Sprint II optimisation of the logs service (Hassane El Khatib)
-- Date searches and newest-first listings scan and sort the whole logs table without these indexes.
CREATE INDEX idx_logs_timestamp ON logs(timestamp, log_id);
CREATE INDEX idx_logs_user_timestamp ON logs(user_id, timestamp);
