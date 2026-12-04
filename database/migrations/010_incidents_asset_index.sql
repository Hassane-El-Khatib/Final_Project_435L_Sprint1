-- Sprint II optimisation of the assets service (Yehia Afesh)
-- GET /assets/<id> lists the incidents of the asset; without this index SQLite scans every incident.
CREATE INDEX idx_incidents_asset ON incidents(asset_id);