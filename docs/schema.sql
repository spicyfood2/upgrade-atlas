-- Upgrade Atlas normalized SQLite schema (version 1)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('whatsnew_313', 'pep_594', 'reviewed_seed')),
    url TEXT NOT NULL,
    fetched_utc TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    UNIQUE (source_kind, content_sha256)
);

CREATE TABLE IF NOT EXISTS removal_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_name TEXT NOT NULL,
    deprecated_in TEXT NOT NULL,
    removed_in TEXT NOT NULL,
    whatsnew_anchor TEXT NOT NULL,
    whatsnew_url TEXT NOT NULL,
    pep_anchor TEXT NOT NULL,
    pep_url TEXT NOT NULL,
    summary_fact TEXT NOT NULL,
    verified_in_both INTEGER NOT NULL CHECK (verified_in_both IN (0, 1)),
    whatsnew_snapshot_id INTEGER NOT NULL REFERENCES source_snapshots(id) ON DELETE RESTRICT,
    pep_snapshot_id INTEGER NOT NULL REFERENCES source_snapshots(id) ON DELETE RESTRICT,
    UNIQUE (module_name, removed_in)
);

CREATE TABLE IF NOT EXISTS crosscheck_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    module_name TEXT NOT NULL,
    detail TEXT NOT NULL,
    source_url TEXT NOT NULL,
    snapshot_id INTEGER NOT NULL REFERENCES source_snapshots(id) ON DELETE RESTRICT,
    UNIQUE (category, module_name)
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_utc TEXT NOT NULL,
    target_release TEXT NOT NULL,
    root_label TEXT NOT NULL,
    files_scanned INTEGER NOT NULL CHECK (files_scanned >= 0),
    findings_count INTEGER NOT NULL CHECK (findings_count >= 0),
    warnings_count INTEGER NOT NULL CHECK (warnings_count >= 0)
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
    removal_record_id INTEGER NOT NULL REFERENCES removal_records(id) ON DELETE RESTRICT,
    relative_path TEXT NOT NULL,
    line_number INTEGER NOT NULL CHECK (line_number >= 1),
    module_name TEXT NOT NULL,
    import_statement TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium')),
    reason TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_removal_records_release_mod
    ON removal_records (removed_in, module_name);

CREATE INDEX IF NOT EXISTS idx_scan_findings_run
    ON scan_findings (scan_run_id);

CREATE INDEX IF NOT EXISTS idx_scan_findings_run_record
    ON scan_findings (scan_run_id, removal_record_id);

CREATE INDEX IF NOT EXISTS idx_scan_findings_module
    ON scan_findings (module_name);

-- Example practical query:
-- List the most frequently flagged removed modules in the latest scan alongside their official PEP 594 links.
SELECT
    r.module_name,
    COUNT(f.id) AS occurrences,
    SUM(CASE WHEN f.confidence = 'medium' THEN 1 ELSE 0 END) AS shadow_risk_count,
    r.pep_url
FROM scan_findings AS f
JOIN removal_records AS r ON r.id = f.removal_record_id
WHERE f.scan_run_id = (SELECT MAX(id) FROM scan_runs)
GROUP BY r.module_name, r.pep_url
ORDER BY occurrences DESC, r.module_name ASC;
