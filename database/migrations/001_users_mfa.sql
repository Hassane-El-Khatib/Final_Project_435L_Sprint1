-- Professional enhancement: Multi-Factor Authentication (Hassane El Khatib)
-- One TOTP secret per user. enabled becomes 1 only after the first code is verified.
-- last_used_step stores the 30-second time step of the last accepted code so a code cannot be replayed.
CREATE TABLE user_mfa (
    user_id         INTEGER PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    secret          TEXT NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    created_at      TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    enabled_at      TEXT,
    last_used_step  INTEGER
);
