-- Every record has its own internal ID and the moment it was made. A scan
-- keeps its ID and was made when it was scanned. SQLite cannot add a column
-- with a non-constant default, so the table is rebuilt
-- (https://sqlite.org/lang_altertable.html#otheralter) with its indexes.
CREATE TABLE IF NOT EXISTS scan_results_new (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL,
    threat_name TEXT NOT NULL DEFAULT '',
    storage_path TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    scanned_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

INSERT INTO scan_results_new (id, user_id, filename, file_size, verdict, threat_name, storage_path, duration_ms, scanned_at, created_at)
SELECT id, user_id, filename, file_size, verdict, threat_name, storage_path, duration_ms, scanned_at, scanned_at
FROM scan_results;

DROP TABLE scan_results;

ALTER TABLE scan_results_new RENAME TO scan_results;

CREATE INDEX IF NOT EXISTS idx_scan_results_user ON scan_results(user_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_scanned ON scan_results(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_results_verdict ON scan_results(verdict);
