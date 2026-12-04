-- Professional enhancement: Database Indexing (Yehia Afesh)
-- Indexes for the selective filters used by the incidents, vulnerabilities and assets services.
-- Justified with EXPLAIN QUERY PLAN and timings in database/benchmarks/index_benchmark.py.
--
-- Rule used: index a filter only when it selects a small part of the table. A filter that matches
-- 10-50% of the rows (status = 'Open' alone, an asset status, a department) is answered as fast or faster
-- by a full scan, and every index makes inserts and updates slower, so those filters are measured in the
-- benchmark but deliberately left without an index.

-- GET /incidents?severity=... and ?severity=...&status=... (e.g. Critical, or Critical + Open).
-- severity comes first so a status-only filter (not selective) keeps its full scan instead of a slower
-- index walk; the trailing created_at, incident_id columns follow the newest-first sort order.
CREATE INDEX idx_incidents_severity_status ON incidents(severity, status, created_at, incident_id);

-- GET /vulnerabilities/search?severity=...&status=... (e.g. Critical + Open)
CREATE INDEX idx_vulnerabilities_severity_status ON vulnerabilities(severity, status);

-- GET /assets/search?criticality=...&type=... and ?ip=...
CREATE INDEX idx_assets_criticality_type ON assets(criticality, asset_type);
CREATE INDEX idx_assets_ip ON assets(ip_address);