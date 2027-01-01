"""Offline tests for the normalized SQLite store, idempotency, FKs, and rollback safety."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from hypothesis import given, strategies as st
from pydantic import ValidationError
import pytest

from upgrade_atlas import PEP_594_URL, WHATSNEW_313_URL
from upgrade_atlas.db import (
    connect_db,
    get_crosscheck_notes,
    get_latest_snapshots,
    get_removal_map,
    import_catalog,
    init_db,
    load_reviewed_seed,
    record_scan_summary,
    search_removals,
)
from upgrade_atlas.fetcher import FetchedDocument, sha256_text
from upgrade_atlas.models import ScanFinding
from upgrade_atlas.parser import ParseError, build_crosschecked_catalog

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture_docs() -> tuple[FetchedDocument, FetchedDocument]:
    wn_html = (FIXTURES / "whatsnew_313_fixture.html").read_text(encoding="utf-8")
    pep_html = (FIXTURES / "pep594_fixture.html").read_text(encoding="utf-8")
    wn_doc = FetchedDocument(
        source_kind="whatsnew_313",
        url=WHATSNEW_313_URL,
        fetched_utc="2026-12-29T00:00:00Z",
        content_sha256=sha256_text(wn_html),
        html=wn_html,
    )
    pep_doc = FetchedDocument(
        source_kind="pep_594",
        url=PEP_594_URL,
        fetched_utc="2026-12-29T00:00:00Z",
        content_sha256=sha256_text(pep_html),
        html=pep_html,
    )
    return wn_doc, pep_doc


def test_idempotent_reload_does_not_duplicate_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "atlas.sqlite3"
    wn_doc, pep_doc = _fixture_docs()
    catalog = build_crosschecked_catalog(wn_doc.html, pep_doc.html)

    conn = connect_db(db_path)
    try:
        assert import_catalog(conn, catalog, wn_doc, pep_doc) == 19
        assert import_catalog(conn, catalog, wn_doc, pep_doc) == 19

        rec_count = conn.execute("SELECT COUNT(*) FROM removal_records").fetchone()[0]
        snap_count = conn.execute("SELECT COUNT(*) FROM source_snapshots").fetchone()[0]
        note_count = conn.execute("SELECT COUNT(*) FROM crosscheck_notes").fetchone()[0]
        mig_ver = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]

        assert rec_count == 19
        assert snap_count == 2
        assert note_count == 4
        assert mig_ver == 1
    finally:
        conn.close()


def test_failed_refresh_or_transaction_rollback_preserves_valid_catalog(tmp_path: Path) -> None:
    db_path = tmp_path / "atlas.sqlite3"
    conn = connect_db(db_path)
    try:
        init_db(conn)
        assert load_reviewed_seed(conn) == 19
        before_modules = set(get_removal_map(conn).keys())
        assert len(before_modules) == 19

        # 1. Malformed HTML fails before any DB write.
        malformed = (FIXTURES / "malformed_whatsnew.html").read_text(encoding="utf-8")
        pep_html = (FIXTURES / "pep594_fixture.html").read_text(encoding="utf-8")
        with pytest.raises(ParseError):
            build_crosschecked_catalog(malformed, pep_html)

        # 2. Failed explicit transaction rolls back completely.
        with pytest.raises(sqlite3.IntegrityError):
            with conn:
                conn.execute("DELETE FROM removal_records WHERE module_name = 'imghdr'")
                # Violate foreign key constraint on purpose to trigger rollback.
                conn.execute(
                    """
                    INSERT INTO removal_records (
                        module_name, deprecated_in, removed_in,
                        whatsnew_anchor, whatsnew_url, pep_anchor, pep_url,
                        summary_fact, verified_in_both,
                        whatsnew_snapshot_id, pep_snapshot_id
                    ) VALUES ('broken', '3.11', '3.13', 'a', 'u', 'p', 'pu', 's', 1, 99999, 99999)
                    """
                )

        after_modules = set(get_removal_map(conn).keys())
        assert after_modules == before_modules
        assert "imghdr" in after_modules
        assert len(get_crosscheck_notes(conn)) == 4
    finally:
        conn.close()


def test_parameterized_search_and_scan_persistence(tmp_path: Path) -> None:
    conn = connect_db(tmp_path / "atlas.sqlite3")
    try:
        load_reviewed_seed(conn)
        hits = search_removals(conn, "imghdr")
        assert [h.module_name for h in hits] == ["imghdr"]

        # SQL injection-like string is treated purely as a literal search term.
        weird = search_removals(conn, "imghdr' OR '1'='1")
        assert weird == []

        run_id = record_scan_summary(
            conn,
            target_release="3.13",
            root_label="sample",
            files_scanned=3,
            findings=[
                {
                    "file": "app.py",
                    "line": 1,
                    "module": "imghdr",
                    "statement": "import imghdr as img",
                    "confidence": "high",
                    "reason": "Removed in 3.13",
                }
            ],
            warnings_count=0,
        )
        assert run_id >= 1
        row = conn.execute(
            "SELECT module_name, relative_path, line_number FROM scan_findings WHERE scan_run_id = ?",
            (run_id,),
        ).fetchone()
        assert row["module_name"] == "imghdr"
        assert row["relative_path"] == "app.py"
        assert row["line_number"] == 1

        # Escaped LIKE wildcards: `_` and `%` do not match arbitrary modules.
        assert search_removals(conn, "_") == []
        assert search_removals(conn, "%") == []
        assert search_removals(conn, "   ") == []

        # Execute the documented analytical SQL query from docs/schema.sql against real data.
        agg = conn.execute(
            """
            SELECT
                r.module_name,
                COUNT(f.id) AS occurrences,
                SUM(CASE WHEN f.confidence = 'medium' THEN 1 ELSE 0 END) AS shadow_risk_count,
                r.pep_url
            FROM scan_findings AS f
            JOIN removal_records AS r ON r.id = f.removal_record_id
            WHERE f.scan_run_id = (SELECT MAX(id) FROM scan_runs)
            GROUP BY r.module_name, r.pep_url
            ORDER BY occurrences DESC, r.module_name ASC
            """
        ).fetchall()
        assert len(agg) == 1
        assert agg[0]["module_name"] == "imghdr"
        assert agg[0]["occurrences"] == 1
    finally:
        conn.close()


def test_stale_crosscheck_notes_are_pruned_on_clean_refresh(tmp_path: Path) -> None:
    db_path = tmp_path / "refresh.sqlite3"
    wn_doc, pep_doc = _fixture_docs()
    dup_html = (FIXTURES / "duplicated_whatsnew.html").read_text(encoding="utf-8")
    partial_doc = FetchedDocument(
        source_kind="whatsnew_313",
        url=WHATSNEW_313_URL,
        fetched_utc="2026-12-28T00:00:00Z",
        content_sha256=sha256_text(dup_html),
        html=dup_html,
    )
    partial_catalog = build_crosschecked_catalog(dup_html, pep_doc.html)
    full_catalog = build_crosschecked_catalog(wn_doc.html, pep_doc.html)

    conn = connect_db(db_path)
    try:
        import_catalog(conn, partial_catalog, partial_doc, pep_doc)
        assert any(n.category == "discrepancy_pep_only" for n in get_crosscheck_notes(conn))

        import_catalog(conn, full_catalog, wn_doc, pep_doc)
        notes = get_crosscheck_notes(conn)
        assert not any(n.category == "discrepancy_pep_only" for n in notes)
        assert len(notes) == 4
    finally:
        conn.close()


def test_schema_sql_matches_docs_schema_file() -> None:
    from upgrade_atlas.db import SCHEMA_SQL

    docs_sql = (Path(__file__).resolve().parents[1] / "docs" / "schema.sql").read_text(
        encoding="utf-8"
    )
    ddl_part = docs_sql.split("-- Example practical query:")[0]
    # Strip leading comment line from docs/schema.sql before comparing DDL.
    ddl_clean = "\n".join(
        line for line in ddl_part.splitlines() if not line.strip().startswith("--")
    ).strip()
    assert ddl_clean == SCHEMA_SQL.strip()


def _load_raw_seed() -> dict[str, object]:
    seed_path = (
        Path(__file__).resolve().parents[1] / "src" / "upgrade_atlas" / "data" / "pep594_seed.json"
    )
    loaded = json.loads(seed_path.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_malformed_seed_rows_are_rejected_and_preserve_existing_db(tmp_path: Path) -> None:
    conn = connect_db(tmp_path / "seed_guard.sqlite3")
    try:
        assert load_reviewed_seed(conn) == 19
        before_records = get_removal_map(conn)
        before_notes = get_crosscheck_notes(conn)
        before_snaps = get_latest_snapshots(conn)
        assert len(before_snaps) == 2

        # 1. Invalid URL scheme in seed record
        bad_url_seed = _load_raw_seed()
        raw_records = bad_url_seed["records"]
        assert isinstance(raw_records, list)
        records = list(raw_records)
        first = dict(records[0])
        first["whatsnew_url"] = "javascript:alert(1)"
        records[0] = first
        bad_url_seed["records"] = records
        with pytest.raises(ValidationError):
            load_reviewed_seed(conn, seed_text=json.dumps(bad_url_seed))

        # 2. Invalid SHA-256 digest in source snapshot metadata
        bad_sha_seed = _load_raw_seed()
        raw_sources = bad_sha_seed["sources"]
        assert isinstance(raw_sources, dict)
        sources = dict(raw_sources)
        wn_meta = dict(sources["whatsnew_313"])
        wn_meta["content_sha256"] = "not-a-sha256"
        sources["whatsnew_313"] = wn_meta
        bad_sha_seed["sources"] = sources
        with pytest.raises(ValidationError):
            load_reviewed_seed(conn, seed_text=json.dumps(bad_sha_seed))

        # 3. Empty records list rejected
        empty_seed = _load_raw_seed()
        empty_seed["records"] = []
        with pytest.raises(ValidationError):
            load_reviewed_seed(conn, seed_text=json.dumps(empty_seed))

        # DB state is strictly invariant across all rejected seed loads.
        assert get_removal_map(conn) == before_records
        assert get_crosscheck_notes(conn) == before_notes
        assert get_latest_snapshots(conn) == before_snaps
    finally:
        conn.close()


@given(bad_line=st.integers(max_value=0))
def test_record_scan_summary_rejects_invalid_findings_with_rollback_invariance(
    bad_line: int,
) -> None:
    conn = connect_db(":memory:")
    try:
        load_reviewed_seed(conn)
        runs_before = conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
        findings_before = conn.execute("SELECT COUNT(*) FROM scan_findings").fetchone()[0]

        with pytest.raises(ValidationError):
            record_scan_summary(
                conn,
                target_release="3.13",
                root_label="proj",
                files_scanned=2,
                findings=[
                    {
                        "file": "ok.py",
                        "line": 10,
                        "module": "imghdr",
                        "statement": "import imghdr",
                        "confidence": "high",
                        "reason": "Removed in 3.13",
                    },
                    {
                        "file": "bad.py",
                        "line": bad_line,
                        "module": "cgi",
                        "statement": "import cgi",
                        "confidence": "high",
                        "reason": "Removed in 3.13",
                    },
                ],
                warnings_count=0,
            )

        assert conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0] == runs_before
        assert conn.execute("SELECT COUNT(*) FROM scan_findings").fetchone()[0] == findings_before
    finally:
        conn.close()


def test_record_scan_summary_accepts_validated_scan_finding_models() -> None:
    conn = connect_db(":memory:")
    try:
        load_reviewed_seed(conn)
        finding = ScanFinding(
            file="pkg/mod.py",
            line=42,
            module="telnetlib",
            statement="import telnetlib",
            confidence="medium",
            reason="Possible local shadow",
        )
        run_id = record_scan_summary(
            conn,
            target_release="3.13",
            root_label="pkg",
            files_scanned=1,
            findings=[finding],
            warnings_count=1,
        )
        row = conn.execute(
            "SELECT relative_path, line_number, module_name, confidence FROM scan_findings WHERE scan_run_id = ?",
            (run_id,),
        ).fetchone()
        assert (
            row["relative_path"],
            row["line_number"],
            row["module_name"],
            row["confidence"],
        ) == (
            "pkg/mod.py",
            42,
            "telnetlib",
            "medium",
        )
    finally:
        conn.close()


def test_sqlite_constraints_enforce_schema_invariants() -> None:
    conn = connect_db(":memory:")
    try:
        load_reviewed_seed(conn)
        # CHECK constraint rejects invalid source_kind
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO source_snapshots (source_kind, url, fetched_utc, content_sha256) "
                "VALUES ('untrusted', 'https://example.com', '2026-12-29T00:00:00Z', 'a')"
            )

        # CHECK constraint rejects negative files_scanned
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO scan_runs (scanned_utc, target_release, root_label, files_scanned, findings_count, warnings_count) "
                "VALUES ('2026-12-29T00:00:00Z', '3.13', 'x', -1, 0, 0)"
            )

        # CHECK constraint rejects line_number < 1 and invalid confidence in scan_findings
        run_id = conn.execute(
            "INSERT INTO scan_runs (scanned_utc, target_release, root_label, files_scanned, findings_count, warnings_count) "
            "VALUES ('2026-12-29T00:00:00Z', '3.13', 'x', 1, 0, 0)"
        ).lastrowid
        rec_id = conn.execute("SELECT id FROM removal_records LIMIT 1").fetchone()[0]

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO scan_findings (scan_run_id, removal_record_id, relative_path, line_number, module_name, import_statement, confidence, reason) "
                "VALUES (?, ?, 'a.py', 0, 'imghdr', 'import imghdr', 'high', 'r')",
                (run_id, rec_id),
            )

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO scan_findings (scan_run_id, removal_record_id, relative_path, line_number, module_name, import_statement, confidence, reason) "
                "VALUES (?, ?, 'a.py', 1, 'imghdr', 'import imghdr', 'low', 'r')",
                (run_id, rec_id),
            )
    finally:
        conn.close()
