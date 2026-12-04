-- Professional enhancement: External Threat-Intelligence Feed (Abdul Rahman Habbal)
-- Normalised results of external lookups. Each row records where the data came from and when,
-- and is used as the fallback when the feed is unavailable (circuit open).
CREATE TABLE threat_enrichments (
    enrichment_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id      INTEGER NOT NULL REFERENCES threats(threat_id) ON DELETE CASCADE,
    source         TEXT NOT NULL,
    reputation     TEXT NOT NULL CHECK (reputation IN ('malicious', 'suspicious', 'benign', 'test', 'unknown')),
    confidence     INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    tags           TEXT NOT NULL DEFAULT '[]',
    summary        TEXT,
    references_json TEXT NOT NULL DEFAULT '[]',
    first_seen     TEXT,
    last_seen      TEXT,
    retrieved_at   TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);

CREATE INDEX idx_enrichments_threat ON threat_enrichments(threat_id, retrieved_at);
