"""Pure static AST scanner for removed Python 3.13 PEP 594 stdlib imports.

Files are parsed via `ast.parse` only and are never imported or executed.
Reported paths are strictly relative to the selected target so absolute local
filesystem paths are never exposed in reports or CLI output.
"""

from __future__ import annotations

import ast
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from upgrade_atlas import TARGET_RELEASE
from upgrade_atlas.parser import RemovalRecord

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "__pycache__",
        "site-packages",
        "dist-packages",
        "node_modules",
        "build",
        "dist",
    }
)


@dataclass(frozen=True)
class Finding:
    """A detected import of a Python 3.13 PEP 594 removed standard-library module."""

    file: str
    line: int
    module: str
    affected_release: str
    confidence: str
    reason: str
    statement: str
    whatsnew_url: str
    pep_url: str
    shadowed_by: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "module": self.module,
            "affected_release": self.affected_release,
            "confidence": self.confidence,
            "reason": self.reason,
            "statement": self.statement,
            "whatsnew_url": self.whatsnew_url,
            "pep_url": self.pep_url,
            "shadowed_by": self.shadowed_by,
        }


@dataclass(frozen=True)
class ScanWarning:
    """A non-fatal diagnostic emitted during static scanning."""

    file: str
    line: int | None
    kind: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "kind": self.kind,
            "message": self.message,
        }


@dataclass(frozen=True)
class ScanResult:
    """Complete result of scanning one selected target file or directory tree."""

    root_label: str
    target_release: str
    files_scanned: int
    findings: tuple[Finding, ...]
    warnings: tuple[ScanWarning, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "root_label": self.root_label,
            "target_release": self.target_release,
            "files_scanned": self.files_scanned,
            "findings_count": len(self.findings),
            "warnings_count": len(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
            "warnings": [w.to_dict() for w in self.warnings],
        }


def _is_ignored_dir(dir_path: Path) -> bool:
    if dir_path.name in IGNORED_DIRS:
        return True
    # Also skip custom-named virtual environments that contain pyvenv.cfg.
    if (dir_path / "pyvenv.cfg").is_file():
        return True
    return False


def collect_python_files(target: Path) -> tuple[Path, list[Path], list[ScanWarning]]:
    """Collect explicitly selected Python files while skipping virtual environments."""
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target.name}")

    if target.is_file():
        if target.suffix != ".py":
            raise ValueError(f"Selected file is not a Python (.py) file: {target.name}")
        return target.parent, [target], []

    files: list[Path] = []
    walk_warnings: list[ScanWarning] = []

    def _walk(current: Path) -> None:
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            rel_dir = "." if current == target else current.relative_to(target).as_posix()
            walk_warnings.append(
                ScanWarning(
                    file=rel_dir,
                    line=None,
                    kind="read_error",
                    message=f"Skipped unreadable directory: {type(exc).__name__}",
                )
            )
            return
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if _is_ignored_dir(entry):
                    continue
                _walk(entry)
            elif entry.is_file() and entry.suffix == ".py":
                files.append(entry)

    _walk(target)
    return target, files, walk_warnings


def _index_local_modules(
    root: Path,
    py_files: Iterable[Path],
    *,
    single_file_parent: Path | None = None,
) -> dict[str, set[str]]:
    """Index local module/package names by parent directory to detect local shadowing."""
    by_dir: dict[str, set[str]] = {}
    for file_path in py_files:
        rel = file_path.relative_to(root)
        parent_key = "." if str(rel.parent) == "." else rel.parent.as_posix()
        if file_path.name == "__init__.py" and len(rel.parts) >= 2:
            pkg_parent = "." if len(rel.parts) == 2 else Path(*rel.parts[:-2]).as_posix()
            pkg_name = rel.parts[-2]
            by_dir.setdefault(pkg_parent, set()).add(pkg_name)
        elif file_path.stem != "__init__":
            by_dir.setdefault(parent_key, set()).add(file_path.stem)

    if single_file_parent is not None:
        try:
            for sibling in single_file_parent.iterdir():
                if sibling.is_symlink():
                    continue
                if sibling.is_file() and sibling.suffix == ".py" and sibling.stem != "__init__":
                    by_dir.setdefault(".", set()).add(sibling.stem)
                elif sibling.is_dir() and (sibling / "__init__.py").is_file():
                    by_dir.setdefault(".", set()).add(sibling.name)
        except OSError:
            pass

    return by_dir


def _find_local_shadow(
    module_name: str,
    rel_file: Path,
    local_modules: dict[str, set[str]],
) -> str | None:
    """Return a relative hint if a local file/package could shadow `module_name`."""
    parent_key = "." if str(rel_file.parent) == "." else rel_file.parent.as_posix()
    if module_name in local_modules.get(parent_key, set()):
        prefix = "" if parent_key == "." else f"{parent_key}/"
        return f"{prefix}{module_name}.py (or package {prefix}{module_name}/)"
    if parent_key != "." and module_name in local_modules.get(".", set()):
        return f"{module_name}.py (or package {module_name}/) at scan root"
    return None


def _source_excerpt(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _collect_importlib_aliases(tree: ast.AST) -> tuple[set[str], set[str]]:
    """Track aliases for `importlib`, `builtins`, and `importlib.import_module`."""
    importlib_names: set[str] = {"importlib"}
    import_module_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "importlib":
                    importlib_names.add(alias.asname or "importlib")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "importlib":
            for alias in node.names:
                if alias.name == "import_module":
                    import_module_names.add(alias.asname or "import_module")
    return importlib_names, import_module_names


def _dynamic_import_target(
    node: ast.Call,
    importlib_names: set[str],
    import_module_names: set[str],
) -> str | None:
    """Identify unsupported dynamic import calls (`__import__`, `importlib.import_module`)."""
    func = node.func
    if isinstance(func, ast.Name):
        if func.id == "__import__":
            return "__import__(...)"
        if func.id in import_module_names:
            return f"{func.id}(...)"
    if isinstance(func, ast.Attribute):
        if func.attr == "import_module" and isinstance(func.value, ast.Name):
            if func.value.id in importlib_names:
                return f"{func.value.id}.import_module(...)"
        if func.attr == "__import__" and isinstance(func.value, ast.Name):
            if func.value.id == "builtins":
                return "builtins.__import__(...)"
    return None


def scan_path(
    target: Path,
    catalog: dict[str, RemovalRecord],
    *,
    target_release: str = TARGET_RELEASE,
) -> ScanResult:
    """Scan a selected Python file or directory tree against the removal catalog."""
    root, py_files, walk_warnings = collect_python_files(target)
    local_modules = _index_local_modules(
        root,
        py_files,
        single_file_parent=target.parent if target.is_file() else None,
    )
    root_label = target.name or "."

    findings: list[Finding] = []
    warnings: list[ScanWarning] = list(walk_warnings)

    for py_file in py_files:
        rel_path = py_file.relative_to(root)
        rel_posix = rel_path.as_posix()
        try:
            with tokenize.open(py_file) as handle:
                source = handle.read()
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            warnings.append(
                ScanWarning(
                    file=rel_posix,
                    line=None,
                    kind="read_error",
                    message=f"Could not read source file: {type(exc).__name__}",
                )
            )
            continue

        try:
            tree = ast.parse(source, filename=rel_posix)
        except SyntaxError as exc:
            warnings.append(
                ScanWarning(
                    file=rel_posix,
                    line=exc.lineno,
                    kind="syntax_error",
                    message=f"Skipped due to SyntaxError: {exc.msg}",
                )
            )
            continue

        lines = source.splitlines()
        importlib_names, import_module_names = _collect_importlib_aliases(tree)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".", 1)[0]
                    record = catalog.get(top_mod)
                    if record is None:
                        continue
                    shadow = _find_local_shadow(top_mod, rel_path, local_modules)
                    if shadow:
                        confidence = "medium"
                        reason = (
                            f"Imports `{alias.name}` (removed in Python {record.removed_in} under PEP 594), "
                            f"but a local `{shadow}` exists and may shadow the standard library."
                        )
                        warnings.append(
                            ScanWarning(
                                file=rel_posix,
                                line=node.lineno,
                                kind="local_shadowing",
                                message=(
                                    f"`import {alias.name}` may resolve to local `{shadow}` "
                                    "instead of the removed standard-library module."
                                ),
                            )
                        )
                    else:
                        confidence = "high"
                        reason = (
                            f"Imports `{alias.name}`; `{top_mod}` was removed from the standard library "
                            f"in Python {record.removed_in} (PEP 594)."
                        )
                    findings.append(
                        Finding(
                            file=rel_posix,
                            line=node.lineno,
                            module=top_mod,
                            affected_release=record.removed_in,
                            confidence=confidence,
                            reason=reason,
                            statement=_source_excerpt(lines, node.lineno),
                            whatsnew_url=record.whatsnew_url,
                            pep_url=record.pep_url,
                            shadowed_by=shadow,
                        )
                    )

            elif isinstance(node, ast.ImportFrom):
                # Explicitly skip local relative imports (e.g., `from . import cgi`).
                if node.level > 0 or not node.module:
                    continue
                top_mod = node.module.split(".", 1)[0]
                record = catalog.get(top_mod)
                if record is None:
                    continue
                shadow = _find_local_shadow(top_mod, rel_path, local_modules)
                imported_names = ", ".join(a.name for a in node.names)
                if shadow:
                    confidence = "medium"
                    reason = (
                        f"Imports `{imported_names}` from `{node.module}` (removed in Python {record.removed_in} "
                        f"under PEP 594), but a local `{shadow}` exists and may shadow the standard library."
                    )
                    warnings.append(
                        ScanWarning(
                            file=rel_posix,
                            line=node.lineno,
                            kind="local_shadowing",
                            message=(
                                f"`from {node.module} import ...` may resolve to local `{shadow}` "
                                "instead of the removed standard-library module."
                            ),
                        )
                    )
                else:
                    confidence = "high"
                    reason = (
                        f"Imports `{imported_names}` from `{node.module}`; `{top_mod}` was removed "
                        f"from the standard library in Python {record.removed_in} (PEP 594)."
                    )
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=node.lineno,
                        module=top_mod,
                        affected_release=record.removed_in,
                        confidence=confidence,
                        reason=reason,
                        statement=_source_excerpt(lines, node.lineno),
                        whatsnew_url=record.whatsnew_url,
                        pep_url=record.pep_url,
                        shadowed_by=shadow,
                    )
                )

            elif isinstance(node, ast.Call):
                dyn = _dynamic_import_target(node, importlib_names, import_module_names)
                if dyn is not None:
                    warnings.append(
                        ScanWarning(
                            file=rel_posix,
                            line=node.lineno,
                            kind="dynamic_import",
                            message=(
                                f"Unsupported dynamic import `{dyn}`; static AST analysis cannot "
                                "guarantee whether it loads a removed PEP 594 module at runtime."
                            ),
                        )
                    )

    findings.sort(key=lambda f: (f.file, f.line, f.module))
    warnings.sort(key=lambda w: (w.file, w.line or 0, w.kind, w.message))

    return ScanResult(
        root_label=root_label,
        target_release=target_release,
        files_scanned=len(py_files),
        findings=tuple(findings),
        warnings=tuple(warnings),
    )
