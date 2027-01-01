"""Normalized, versioned SQLite catalog and scan history store for Upgrade Atlas."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

from upgrade_atlas import TARGET_RELEASE
from upgrade_atlas.fetcher import FetchedDocument
from upgrade_atlas.models import (
    CrossCheckNote,
    RemovalRecord,
    ScanFinding,
    SeedPayload,
    SourceSnapshot,
)
from upgrade_atlas.parser import ParsedCatalog

SCHEMA_VERSION = 1

SCHEMA_SQL = """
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
"""


SnapshotInfo = SourceSnapshot


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect_db(db_path: Path | str) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys enabled and row factory set."""
    if str(db_path) != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(conn: sqlite3.Connection) -> int:
    """Apply versioned schema migrations idempotently and return current schema version."""
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(SCHEMA_SQL)
    row = conn.execute(
        "SELECT COALESCE(MAX(version), 0) AS current_version FROM schema_migrations"
    ).fetchone()
    current = int(row["current_version"]) if row else 0
    if current < SCHEMA_VERSION:
        with conn:
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_utc) VALUES (?, ?)",
                (SCHEMA_VERSION, _utc_now()),
            )
    return SCHEMA_VERSION


def _upsert_snapshot(conn: sqlite3.Connection, snapshot: SourceSnapshot) -> int:
    conn.execute(
        """
        INSERT INTO source_snapshots (source_kind, url, fetched_utc, content_sha256)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(source_kind, content_sha256) DO UPDATE SET
            url = excluded.url,
            fetched_utc = excluded.fetched_utc
        """,
        (
            snapshot.source_kind,
            snapshot.url,
            snapshot.fetched_utc,
            snapshot.content_sha256,
        ),
    )
    row = conn.execute(
        "SELECT id FROM source_snapshots WHERE source_kind = ? AND content_sha256 = ?",
        (snapshot.source_kind, snapshot.content_sha256),
    ).fetchone()
    if row is None:
        raise sqlite3.OperationalError("Failed to read back upserted snapshot id.")
    return int(row["id"])


def _validate_snapshot_doc(doc: FetchedDocument) -> SourceSnapshot:
    return SourceSnapshot.model_validate(
        {
            "source_kind": doc.source_kind,
            "url": doc.url,
            "fetched_utc": doc.fetched_utc,
            "content_sha256": doc.content_sha256,
        }
    )


def import_catalog(
    conn: sqlite3.Connection,
    catalog: ParsedCatalog,
    whatsnew_doc: FetchedDocument,
    pep594_doc: FetchedDocument,
) -> int:
    """Transactionally import parsed removal records and cross-check notes.

    If validation fails or an exception occurs mid-import, SQLite rolls back
    the transaction and preserves the last valid catalog intact.
    """
    if not catalog.records:
        raise ValueError("Refusing to import an empty removal catalog.")

    wn_snapshot = _validate_snapshot_doc(whatsnew_doc)
    pep_snapshot = _validate_snapshot_doc(pep594_doc)
    validated_records = tuple(RemovalRecord.model_validate(rec) for rec in catalog.records)
    validated_notes = tuple(CrossCheckNote.model_validate(note) for note in catalog.notes)

    init_db(conn)
    with conn:
        wn_snap_id = _upsert_snapshot(conn, wn_snapshot)
        pep_snap_id = _upsert_snapshot(conn, pep_snapshot)

        for rec in validated_records:
            conn.execute(
                """
                INSERT INTO removal_records (
                    module_name, deprecated_in, removed_in,
                    whatsnew_anchor, whatsnew_url, pep_anchor, pep_url,
                    summary_fact, verified_in_both,
                    whatsnew_snapshot_id, pep_snapshot_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(module_name, removed_in) DO UPDATE SET
                    deprecated_in = excluded.deprecated_in,
                    whatsnew_anchor = excluded.whatsnew_anchor,
                    whatsnew_url = excluded.whatsnew_url,
                    pep_anchor = excluded.pep_anchor,
                    pep_url = excluded.pep_url,
                    summary_fact = excluded.summary_fact,
                    verified_in_both = excluded.verified_in_both,
                    whatsnew_snapshot_id = excluded.whatsnew_snapshot_id,
                    pep_snapshot_id = excluded.pep_snapshot_id
                """,
                (
                    rec.module_name,
                    rec.deprecated_in,
                    rec.removed_in,
                    rec.whatsnew_anchor,
                    rec.whatsnew_url,
                    rec.pep_anchor,
                    rec.pep_url,
                    rec.summary_fact,
                    1 if rec.verified_in_both else 0,
                    wn_snap_id,
                    pep_snap_id,
                ),
            )

        conn.execute("DELETE FROM crosscheck_notes")
        for note in validated_notes:
            snap_id = (
                wn_snap_id
                if note.category in ("private_companion_extension", "discrepancy_whatsnew_only")
                else pep_snap_id
            )
            conn.execute(
                """
                INSERT INTO crosscheck_notes (category, module_name, detail, source_url, snapshot_id)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(category, module_name) DO UPDATE SET
                    detail = excluded.detail,
                    source_url = excluded.source_url,
                    snapshot_id = excluded.snapshot_id
                """,
                (note.category, note.module_name, note.detail, note.source_url, snap_id),
            )

    return len(validated_records)


def load_reviewed_seed(
    conn: sqlite3.Connection,
    *,
    seed_text: str | None = None,
) -> int:
    """Validate and load the reviewed offline PEP 594 fact seed into the SQLite catalog."""
    raw_text = (
        seed_text
        if seed_text is not None
        else resources.files("upgrade_atlas.data")
        .joinpath("pep594_seed.json")
        .read_text(encoding="utf-8")
    )
    payload = SeedPayload.model_validate_json(raw_text)
    wn_meta = payload.sources.whatsnew_313
    pep_meta = payload.sources.pep_594

    catalog = ParsedCatalog(
        records=payload.records,
        notes=payload.notes,
        whatsnew_count=len(payload.records),
        pep594_target_count=len(payload.records),
        pep594_earlier_count=sum(
            1 for n in payload.notes if n.category == "earlier_removal_excluded"
        ),
    )
    wn_doc = FetchedDocument(
        source_kind="whatsnew_313",
        url=wn_meta.url,
        fetched_utc=wn_meta.fetched_utc,
        content_sha256=wn_meta.content_sha256,
        html="",
        from_cache=True,
    )
    pep_doc = FetchedDocument(
        source_kind="pep_594",
        url=pep_meta.url,
        fetched_utc=pep_meta.fetched_utc,
        content_sha256=pep_meta.content_sha256,
        html="",
        from_cache=True,
    )
    return import_catalog(conn, catalog, wn_doc, pep_doc)


def get_removal_map(
    conn: sqlite3.Connection,
    *,
    target_release: str = TARGET_RELEASE,
) -> dict[str, RemovalRecord]:
    """Return all removal records for target_release keyed by module name."""
    rows = conn.execute(
        """
        SELECT module_name, deprecated_in, removed_in,
               whatsnew_anchor, whatsnew_url, pep_anchor, pep_url,
               summary_fact, verified_in_both
        FROM removal_records
        WHERE removed_in = ?
        ORDER BY module_name
        """,
        (target_release,),
    ).fetchall()
    return {
        row["module_name"]: RemovalRecord(
            module_name=row["module_name"],
            deprecated_in=row["deprecated_in"],
            removed_in=row["removed_in"],
            whatsnew_anchor=row["whatsnew_anchor"],
            whatsnew_url=row["whatsnew_url"],
            pep_anchor=row["pep_anchor"],
            pep_url=row["pep_url"],
            summary_fact=row["summary_fact"],
            verified_in_both=bool(row["verified_in_both"]),
        )
        for row in rows
    }


def search_removals(conn: sqlite3.Connection, query: str) -> list[RemovalRecord]:
    """Parameterized case-insensitive substring search with escaped LIKE wildcards."""
    cleaned = query.strip()
    if not cleaned:
        return []
    escaped = cleaned.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"
    rows = conn.execute(
        """
        SELECT module_name, deprecated_in, removed_in,
               whatsnew_anchor, whatsnew_url, pep_anchor, pep_url,
               summary_fact, verified_in_both
        FROM removal_records
        WHERE LOWER(module_name) LIKE LOWER(?) ESCAPE '\\'
           OR LOWER(summary_fact) LIKE LOWER(?) ESCAPE '\\'
        ORDER BY module_name
        """,
        (pattern, pattern),
    ).fetchall()
    return [
        RemovalRecord(
            module_name=row["module_name"],
            deprecated_in=row["deprecated_in"],
            removed_in=row["removed_in"],
            whatsnew_anchor=row["whatsnew_anchor"],
            whatsnew_url=row["whatsnew_url"],
            pep_anchor=row["pep_anchor"],
            pep_url=row["pep_url"],
            summary_fact=row["summary_fact"],
            verified_in_both=bool(row["verified_in_both"]),
        )
        for row in rows
    ]


def get_crosscheck_notes(conn: sqlite3.Connection) -> list[CrossCheckNote]:
    """Return stored cross-check discrepancies and scope exclusions."""
    rows = conn.execute(
        """
        SELECT category, module_name, detail, source_url
        FROM crosscheck_notes
        ORDER BY category, module_name
        """
    ).fetchall()
    return [
        CrossCheckNote(
            category=row["category"],
            module_name=row["module_name"],
            detail=row["detail"],
            source_url=row["source_url"],
        )
        for row in rows
    ]


def get_latest_snapshots(conn: sqlite3.Connection) -> list[SourceSnapshot]:
    """Return the most recently fetched snapshot metadata per source_kind."""
    rows = conn.execute(
        """
        SELECT source_kind, url, fetched_utc, content_sha256
        FROM (
            SELECT source_kind, url, fetched_utc, content_sha256,
                   ROW_NUMBER() OVER (PARTITION BY source_kind ORDER BY fetched_utc DESC, id DESC) AS rn
            FROM source_snapshots
        )
        WHERE rn = 1
        ORDER BY source_kind
        """
    ).fetchall()
    return [
        SourceSnapshot.model_validate(
            {
                "source_kind": row["source_kind"],
                "url": row["url"],
                "fetched_utc": row["fetched_utc"],
                "content_sha256": row["content_sha256"],
            }
        )
        for row in rows
    ]


def record_scan_summary(
    conn: sqlite3.Connection,
    *,
    target_release: str,
    root_label: str,
    files_scanned: int,
    findings: Iterable[ScanFinding | Mapping[str, object]],
    warnings_count: int,
) -> int:
    """Validate and persist one scan run and its linked findings in a single transaction."""
    if files_scanned < 0 or warnings_count < 0:
        raise ValueError("Scan counts must be non-negative.")

    validated_findings = [
        item if isinstance(item, ScanFinding) else ScanFinding.model_validate(item)
        for item in findings
    ]
    with conn:
        id_rows = conn.execute(
            "SELECT id, module_name FROM removal_records WHERE removed_in = ?",
            (target_release,),
        ).fetchall()
        record_ids = {str(r["module_name"]): int(r["id"]) for r in id_rows}
        persisted = [item for item in validated_findings if item.module in record_ids]

        cur = conn.execute(
            """
            INSERT INTO scan_runs (
                scanned_utc, target_release, root_label,
                files_scanned, findings_count, warnings_count
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                _utc_now(),
                target_release,
                root_label,
                files_scanned,
                len(persisted),
                warnings_count,
            ),
        )
        if cur.lastrowid is None:
            raise sqlite3.OperationalError("SQLite did not return a scan_runs row id.")
        run_id = int(cur.lastrowid)
        for item in persisted:
            conn.execute(
                """
                INSERT INTO scan_findings (
                    scan_run_id, removal_record_id, relative_path,
                    line_number, module_name, import_statement,
                    confidence, reason
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    record_ids[item.module],
                    item.file,
                    item.line,
                    item.module,
                    item.statement,
                    item.confidence,
                    item.reason,
                ),
            )
    return run_id
