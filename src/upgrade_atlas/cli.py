"""Command-line interface for Upgrade Atlas.

Exit codes:
  0 — Command succeeded (for `scan`, 0 removed-module findings were detected).
  2 — `scan` completed cleanly and detected one or more removed-module imports.
  1 — Operational error (invalid arguments, missing target, fetch/parse failure).
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from pathlib import Path
from typing import Literal, NoReturn, Sequence

from upgrade_atlas import TARGET_RELEASE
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
from upgrade_atlas.fetcher import FetchError, fetch_all_official_sources
from upgrade_atlas.parser import ParseError, build_crosschecked_catalog
from upgrade_atlas.reporter import format_cli_report, format_html_report, format_json_report
from upgrade_atlas.scanner import scan_path

DEFAULT_DB_PATH = Path(".atlas_cache") / "catalog.sqlite3"
DEFAULT_CACHE_DIR = Path(".atlas_cache") / "http"


def _default_db_path() -> str:
    return os.environ.get("ATLAS_DB_PATH") or str(DEFAULT_DB_PATH)


def _default_cache_dir() -> str:
    return os.environ.get("ATLAS_CACHE_DIR") or str(DEFAULT_CACHE_DIR)


def _ensure_catalog(db_path: Path) -> None:
    """Ensure the SQLite catalog exists and has been populated from the reviewed seed if empty."""
    conn = connect_db(db_path)
    try:
        init_db(conn)
        if not get_removal_map(conn, target_release=TARGET_RELEASE):
            load_reviewed_seed(conn)
    finally:
        conn.close()


def _resolve_demo_sample_dir() -> Path:
    candidates = [
        Path.cwd() / "examples" / "sample",
        Path(__file__).resolve().parents[2] / "examples" / "sample",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError(
        "Could not locate `examples/sample`. Run `python -m upgrade_atlas demo` from the repository root."
    )


class _AtlasArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass exiting with code 1 on usage errors so exit 2 strictly means findings."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _cmd_refresh(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    cache_dir = Path(args.cache_dir)
    try:
        wn_doc, pep_doc = fetch_all_official_sources(
            cache_dir=cache_dir,
            use_cache=not args.no_cache,
            timeout=args.timeout,
        )
        catalog = build_crosschecked_catalog(wn_doc.html, pep_doc.html)
        conn = connect_db(db_path)
        try:
            imported = import_catalog(conn, catalog, wn_doc, pep_doc)
        finally:
            conn.close()
    except (FetchError, ParseError, sqlite3.Error, OSError, ValueError) as exc:
        print(f"Refresh failed (existing catalog unchanged): {exc}", file=sys.stderr)
        return 1

    print(
        f"Catalog refreshed in {db_path.name}: {imported} verified Python {TARGET_RELEASE} "
        f"PEP 594 removals ({catalog.pep594_earlier_count} earlier 3.12 removals excluded)."
    )
    if catalog.notes:
        print(f"Cross-check notes ({len(catalog.notes)}):")
        for note in catalog.notes:
            print(f"  - [{note.category}] {note.module_name}: {note.detail}")
    return 0


def _run_scan(
    target: Path,
    *,
    db_path: Path,
    target_release: str,
    output_dir: Path | None,
    output_format: Literal["text", "json"] = "text",
) -> tuple[int, int]:
    if target_release != TARGET_RELEASE:
        print(
            f"Unsupported target release `{target_release}`. "
            f"Upgrade Atlas currently supports Python 3.12 -> {TARGET_RELEASE} (PEP 594) only.",
            file=sys.stderr,
        )
        return 1, 0

    _ensure_catalog(db_path)
    conn = connect_db(db_path)
    try:
        catalog = get_removal_map(conn, target_release=target_release)
        notes = get_crosscheck_notes(conn)
        snapshots = get_latest_snapshots(conn)
        result = scan_path(target, catalog, target_release=target_release)
        record_scan_summary(
            conn,
            target_release=target_release,
            root_label=result.root_label,
            files_scanned=result.files_scanned,
            findings=[f.to_dict() for f in result.findings],
            warnings_count=len(result.warnings),
        )
    finally:
        conn.close()

    json_report: str | None = None
    if output_format == "json":
        json_report = format_json_report(
            result, catalog_size=len(catalog), snapshots=snapshots, notes=notes
        )
        sys.stdout.write(json_report)
    else:
        print(format_cli_report(result, catalog_size=len(catalog), notes=notes))

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        html_path = output_dir / "report.html"
        json_path = output_dir / "report.json"
        html_path.write_text(
            format_html_report(result, catalog_size=len(catalog), snapshots=snapshots, notes=notes),
            encoding="utf-8",
        )
        json_path.write_text(
            json_report
            if json_report is not None
            else format_json_report(
                result, catalog_size=len(catalog), snapshots=snapshots, notes=notes
            ),
            encoding="utf-8",
        )
        status_stream = sys.stderr if output_format == "json" else sys.stdout
        print(f"\nWrote HTML report: {html_path.as_posix()}", file=status_stream)
        print(f"Wrote JSON report: {json_path.as_posix()}", file=status_stream)

    return (2 if result.findings else 0), len(result.findings)


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.target)
    output_dir = Path(args.output) if args.output else None
    output_format: Literal["text", "json"] = "json" if args.output_format == "json" else "text"
    try:
        code, _ = _run_scan(
            target,
            db_path=Path(args.db),
            target_release=args.target_release,
            output_dir=output_dir,
            output_format=output_format,
        )
        return code
    except (FileNotFoundError, ValueError, sqlite3.Error, OSError) as exc:
        print(f"Scan error: {exc}", file=sys.stderr)
        return 1


def _cmd_demo(args: argparse.Namespace) -> int:
    output_dir = Path(args.output)
    db_path = output_dir / "demo_catalog.sqlite3"
    try:
        sample_dir = _resolve_demo_sample_dir()
        conn = connect_db(db_path)
        try:
            init_db(conn)
            load_reviewed_seed(conn)
        finally:
            conn.close()
        code, _ = _run_scan(
            sample_dir,
            db_path=db_path,
            target_release=TARGET_RELEASE,
            output_dir=output_dir,
        )
        return 0 if code in (0, 2) else code
    except (FileNotFoundError, ValueError, sqlite3.Error, OSError) as exc:
        print(f"Demo error: {exc}", file=sys.stderr)
        return 1


def _cmd_search(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    try:
        _ensure_catalog(db_path)
        conn = connect_db(db_path)
        try:
            matches = search_removals(conn, args.query)
        finally:
            conn.close()
    except (sqlite3.Error, OSError, ValueError) as exc:
        print(f"Search error: {exc}", file=sys.stderr)
        return 1

    if not matches:
        print(f"No Python {TARGET_RELEASE} PEP 594 removal records matched '{args.query}'.")
        return 0

    for rec in matches:
        print(f"{rec.module_name} (deprecated {rec.deprecated_in}, removed {rec.removed_in})")
        print(f"  fact: {rec.summary_fact}")
        print(f"  docs: {rec.whatsnew_url}")
        print(f"  pep : {rec.pep_url}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = _AtlasArgumentParser(
        prog="upgrade-atlas",
        description="Targeted Python 3.12 -> 3.13 migration checker for PEP 594 stdlib removals.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run the offline demo on examples/sample.")
    p_demo.add_argument(
        "--output",
        default="out",
        help="Directory for demo SQLite DB, HTML report, and JSON output (default: out).",
    )
    p_demo.set_defaults(func=_cmd_demo)

    p_refresh = sub.add_parser(
        "refresh",
        help="Fetch and cross-check live Python 3.13 release notes and PEP 594 Table 1.",
    )
    p_refresh.add_argument("--db", default=_default_db_path(), help="Path to SQLite catalog.")
    p_refresh.add_argument(
        "--cache-dir", default=_default_cache_dir(), help="Directory for HTTP cache."
    )
    p_refresh.add_argument("--no-cache", action="store_true", help="Bypass cached HTML.")
    p_refresh.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    p_refresh.set_defaults(func=_cmd_refresh)

    p_scan = sub.add_parser("scan", help="Statically scan a selected Python file or directory.")
    p_scan.add_argument("target", help="Explicit Python file or directory to scan.")
    p_scan.add_argument(
        "--target",
        dest="target_release",
        default=TARGET_RELEASE,
        help="Target Python version (default: 3.13).",
    )
    p_scan.add_argument("--output", default=None, help="Optional directory for HTML/JSON reports.")
    p_scan.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="Stdout output format (default: text).",
    )
    p_scan.add_argument("--db", default=_default_db_path(), help="Path to SQLite catalog.")
    p_scan.set_defaults(func=_cmd_scan)

    p_search = sub.add_parser("search", help="Query the SQLite PEP 594 removal catalog.")
    p_search.add_argument("query", help="Module name or keyword to search.")
    p_search.add_argument("--db", default=_default_db_path(), help="Path to SQLite catalog.")
    p_search.set_defaults(func=_cmd_search)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
