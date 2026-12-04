-- Professional enhancement: Saved Investigations / Favorites (Yehia Afesh)
-- Each analyst, administrator or auditor keeps a private list of bookmarked records.
-- item_id is not a foreign key because it points to one of four tables; a bookmark whose record
-- was deleted is shown as unavailable instead of disappearing silently.
CREATE TABLE saved_items (
    saved_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    item_type   TEXT NOT NULL CHECK (item_type IN ('incident', 'asset', 'vulnerability', 'threat')),
    item_id     INTEGER NOT NULL CHECK (item_id > 0),
    note        TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    UNIQUE (user_id, item_type, item_id)
);

CREATE INDEX idx_saved_items_user ON saved_items(user_id, created_at);
