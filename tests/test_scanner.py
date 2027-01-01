"""Offline tests for the pure AST scanner."""

from __future__ import annotations

from pathlib import Path

from upgrade_atlas.db import connect_db, get_removal_map, load_reviewed_seed
from upgrade_atlas.parser import RemovalRecord
from upgrade_atlas.scanner import scan_path


def _load_catalog() -> dict[str, RemovalRecord]:
    conn = connect_db(":memory:")
    try:
        load_reviewed_seed(conn)
        return get_removal_map(conn)
    finally:
        conn.close()


def test_scanner_detects_import_alias_comma_and_from_imports(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "app.py").write_text(
        "import json\n"
        "import imghdr as img\n"
        "import sndhdr, sunau\n"
        "from cgi import parse_header\n"
        "from pathlib import Path\n",
        encoding="utf-8",
    )

    result = scan_path(target, _load_catalog())
    assert result.files_scanned == 1
    found = [(f.file, f.line, f.module, f.confidence) for f in result.findings]
    assert found == [
        ("app.py", 2, "imghdr", "high"),
        ("app.py", 3, "sndhdr", "high"),
        ("app.py", 3, "sunau", "high"),
        ("app.py", 4, "cgi", "high"),
    ]
    assert result.warnings == ()


def test_scanner_skips_relative_imports_and_virtual_envs(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    (target / "pkg").mkdir(parents=True)
    (target / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (target / "pkg" / "cgi.py").write_text("x = 1\n", encoding="utf-8")
    (target / "pkg" / "worker.py").write_text("from . import cgi\nimport json\n", encoding="utf-8")

    # Virtual environment directories must be ignored even if they contain removed imports.
    (target / ".venv" / "lib").mkdir(parents=True)
    (target / ".venv" / "lib" / "bad.py").write_text("import telnetlib\n", encoding="utf-8")
    (target / "myenv").mkdir()
    (target / "myenv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (target / "myenv" / "bad2.py").write_text("import xdrlib\n", encoding="utf-8")

    result = scan_path(target, _load_catalog())
    assert result.findings == ()
    assert result.files_scanned == 3


def test_scanner_warns_on_local_shadowing_syntax_errors_and_dynamic_imports(
    tmp_path: Path,
) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "pipes.py").write_text("def helper(): return 1\n", encoding="utf-8")
    (target / "uses_shadow.py").write_text("import pipes\n", encoding="utf-8")
    (target / "broken.py").write_text("def bad(:\n    pass\n", encoding="utf-8")
    (target / "dyn.py").write_text(
        "import importlib\nm1 = importlib.import_module('imghdr')\nm2 = __import__('cgi')\n",
        encoding="utf-8",
    )

    result = scan_path(target, _load_catalog())
    assert len(result.findings) == 1
    assert result.findings[0].module == "pipes"
    assert result.findings[0].confidence == "medium"
    assert result.findings[0].shadowed_by is not None

    warning_kinds = [w.kind for w in result.warnings]
    assert "local_shadowing" in warning_kinds
    assert "syntax_error" in warning_kinds
    assert warning_kinds.count("dynamic_import") == 2


def test_scanner_never_executes_scanned_code(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    sentinel = tmp_path / "should_not_exist.txt"
    (target / "side_effect.py").write_text(
        f"import imghdr\nfrom pathlib import Path\nPath({str(sentinel)!r}).write_text('ran')\n",
        encoding="utf-8",
    )

    result = scan_path(target, _load_catalog())
    assert len(result.findings) == 1
    assert not sentinel.exists()


def test_scanner_single_file_shadowing_and_importlib_aliases(tmp_path: Path) -> None:
    target = tmp_path / "proj"
    target.mkdir()
    (target / "pipes.py").write_text("def helper(): return 1\n", encoding="utf-8")
    single = target / "consumer.py"
    single.write_text(
        "import pipes\nfrom importlib import import_module as load_mod\nload_mod('imghdr')\n",
        encoding="utf-8",
    )

    result = scan_path(single, _load_catalog())
    assert len(result.findings) == 1
    assert result.findings[0].confidence == "medium"
    assert result.findings[0].shadowed_by is not None
    kinds = {w.kind for w in result.warnings}
    assert {"local_shadowing", "dynamic_import"} <= kinds
