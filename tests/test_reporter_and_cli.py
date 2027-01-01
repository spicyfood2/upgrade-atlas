"""Offline tests for HTML escaping, report generation, and CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from upgrade_atlas.cli import main
from upgrade_atlas.db import connect_db, get_removal_map, load_reviewed_seed
from upgrade_atlas.reporter import format_html_report
from upgrade_atlas.scanner import scan_path


def test_html_report_escapes_filenames_and_excerpts_and_hides_absolute_paths(
    tmp_path: Path,
) -> None:
    target = tmp_path / "xss_proj"
    target.mkdir()
    # Special characters valid in filenames on Windows/POSIX plus XSS payload in source comment.
    tricky = target / "check&'sample'.py"
    tricky.write_text(
        "import imghdr  # <script>alert('xss')</script> & <b>tag</b>\n",
        encoding="utf-8",
    )

    conn = connect_db(":memory:")
    try:
        load_reviewed_seed(conn)
        catalog = get_removal_map(conn)
    finally:
        conn.close()

    result = scan_path(target, catalog)
    html_out = format_html_report(result, catalog_size=len(catalog))

    assert "<script>alert('xss')</script>" not in html_out
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_out
    assert "check&amp;&#x27;sample&#x27;.py" in html_out
    assert str(tmp_path) not in html_out
    assert "<svg " in html_out
    assert "color-scheme: dark;" in html_out
    assert '<main id="main">' in html_out
    assert 'aria-live="polite"' in html_out


def test_cli_scan_exit_codes_and_search_and_demo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    db_path = tmp_path / "cli_catalog.sqlite3"
    out_dir = tmp_path / "out"

    # 1. Affected sample returns exit code 2 and produces HTML + JSON reports.
    rc_affected = main(
        [
            "scan",
            str(repo_root / "examples" / "sample"),
            "--target",
            "3.13",
            "--output",
            str(out_dir),
            "--db",
            str(db_path),
        ]
    )
    assert rc_affected == 2
    assert (out_dir / "report.html").is_file()
    report_json = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert report_json["catalog_size"] == 19
    assert report_json["scan"]["findings_count"] >= 6

    # 2. Clean control sample returns exit code 0 with zero findings.
    rc_clean = main(
        [
            "scan",
            str(repo_root / "examples" / "clean_sample"),
            "--target",
            "3.13",
            "--db",
            str(db_path),
        ]
    )
    assert rc_clean == 0

    # 3. Search command returns official links for imghdr.
    capsys.readouterr()
    rc_search = main(["search", "imghdr", "--db", str(db_path)])
    captured = capsys.readouterr().out
    assert rc_search == 0
    assert "imghdr" in captured
    assert "https://peps.python.org/pep-0594/#imghdr" in captured

    # 4. Demo command runs cleanly and returns 0.
    demo_out = tmp_path / "demo_out"
    rc_demo = main(["demo", "--output", str(demo_out)])
    assert rc_demo == 0
    assert (demo_out / "report.html").is_file()
    assert (demo_out / "report.json").is_file()


def test_cli_invalid_arguments_exit_1_not_2() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["scan", "--nonexistent-flag"])
    assert exc_info.value.code == 1


def test_reporter_blocks_javascript_urls() -> None:
    from upgrade_atlas.scanner import Finding, ScanResult

    bad_finding = Finding(
        file="a.py",
        line=1,
        module="imghdr",
        affected_release="3.13",
        confidence="high",
        reason="test",
        statement="import imghdr",
        whatsnew_url="javascript:alert(1)",
        pep_url="data:text/html,bad",
    )
    res = ScanResult("sample", "3.13", 1, (bad_finding,), ())
    html_out = format_html_report(res, catalog_size=19)
    assert "javascript:alert(1)" not in html_out
    assert "data:text/html" not in html_out
    assert 'href="#"' in html_out


def test_cli_scan_format_json_outputs_pure_json_and_preserves_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    db_path = tmp_path / "json_cli.sqlite3"
    out_dir = tmp_path / "json_out"

    # 1. Affected sample with --format json + --output: stdout must stay pure JSON.
    rc_affected = main(
        [
            "scan",
            str(repo_root / "examples" / "sample"),
            "--format",
            "json",
            "--output",
            str(out_dir),
            "--db",
            str(db_path),
        ]
    )
    captured = capsys.readouterr()
    assert rc_affected == 2
    parsed = json.loads(captured.out)
    assert parsed["tool"] == "upgrade-atlas"
    assert parsed["catalog_size"] == 19
    assert parsed["scan"]["findings_count"] >= 6
    assert str(tmp_path) not in captured.out
    assert captured.out == (out_dir / "report.json").read_text(encoding="utf-8")

    # 2. Clean sample with --format json returns exit 0 and pure JSON.
    rc_clean = main(
        [
            "scan",
            str(repo_root / "examples" / "clean_sample"),
            "--format",
            "json",
            "--db",
            str(db_path),
        ]
    )
    clean_out = capsys.readouterr().out
    assert rc_clean == 0
    clean_parsed = json.loads(clean_out)
    assert clean_parsed["scan"]["findings_count"] == 0

    # 3. Unknown --format value exits 1 (operational error, not 2).
    with pytest.raises(SystemExit) as exc_info:
        main(["scan", str(repo_root / "examples" / "clean_sample"), "--format", "yaml"])
    assert exc_info.value.code == 1


def test_cli_respects_env_var_defaults_and_flag_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from upgrade_atlas.cli import build_parser

    env_db = tmp_path / "env_catalog.sqlite3"
    env_cache = tmp_path / "env_http_cache"
    monkeypatch.setenv("ATLAS_DB_PATH", str(env_db))
    monkeypatch.setenv("ATLAS_CACHE_DIR", str(env_cache))

    parser = build_parser()
    refresh_args = parser.parse_args(["refresh"])
    assert refresh_args.db == str(env_db)
    assert refresh_args.cache_dir == str(env_cache)

    override_db = tmp_path / "flag_catalog.sqlite3"
    override_cache = tmp_path / "flag_cache"
    override_args = parser.parse_args(
        ["refresh", "--db", str(override_db), "--cache-dir", str(override_cache)]
    )
    assert override_args.db == str(override_db)
    assert override_args.cache_dir == str(override_cache)

    # Search auto-seeds the env-configured DB path when --db is omitted.
    assert main(["search", "imghdr"]) == 0
    assert env_db.is_file()
