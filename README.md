# Upgrade Atlas

[![CI](https://github.com/spicyfood2/upgrade-atlas/actions/workflows/ci.yml/badge.svg)](https://github.com/spicyfood2/upgrade-atlas/actions/workflows/ci.yml)

A targeted Python 3.12 → 3.13 migration checker that extracts the 19 PEP 594 standard-library removals from official Python documentation into a normalized SQLite catalog, scans selected Python files with `ast` without executing them, and links each flagged import back to its file, line, and official source.

> [!NOTE]
> Upgrade Atlas covers only the 19 standard-library modules removed in Python 3.13 under PEP 594. It does not certify full Python 3.13 compatibility, third-party wheel support, C-API changes, or runtime behavior.

![Upgrade Atlas HTML migration report from the offline demo run on synthetic sample files](docs/assets/report-screenshot.png)

*Captured from `python -m upgrade_atlas demo --output out` on the synthetic files in [`examples/sample/`](examples/sample/). Inspect the generated HTML in [`examples/sample_report.html`](examples/sample_report.html).*

---

## Quickstart (Offline)

**Requirements:** Python 3.12+. Core dependencies are `beautifulsoup4` and `pydantic`; optional local API serving adds `fastapi` and `uvicorn`; dev checks use `pytest`, `hypothesis`, `ruff`, and `mypy`.

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install --no-deps -e .

python -m upgrade_atlas demo --output out
```

`demo` seeds `out/demo_catalog.sqlite3` from the reviewed offline PEP 594 dataset, scans [`examples/sample/`](examples/sample/), prints a CLI summary, and writes self-contained `out/report.html` and `out/report.json`.

### Configuration & Environment Variables

Upgrade Atlas requires zero API keys or runtime secrets. Default local paths are documented in [`.env.example`](.env.example):

| Variable | Default | Used By |
| --- | --- | --- |
| `ATLAS_DB_PATH` | `.atlas_cache/catalog.sqlite3` | CLI (`scan`, `search`, `refresh`, overridable via `--db`) and optional FastAPI app (`create_app()`) |
| `ATLAS_CACHE_DIR` | `.atlas_cache/http` | CLI `refresh` HTTP cache directory (overridable via `--cache-dir`) |

---

## Commands & Exit Codes

```bash
# 1. Offline demo (synthetic sample -> out/report.html + out/report.json)
python -m upgrade_atlas demo --output out

# 2. Refresh the SQLite catalog from live official Python 3.13 docs & PEP 594 Table 1
python -m upgrade_atlas refresh

# 3. Scan an affected sample and write HTML + JSON reports
python -m upgrade_atlas scan examples/sample --target 3.13 --output out

# 4. Stream validated JSON findings directly to stdout (machine-readable)
python -m upgrade_atlas scan examples/sample --target 3.13 --format json

# 5. Scan the clean control sample (exit 0, zero findings)
python -m upgrade_atlas scan examples/clean_sample --target 3.13

# 6. Query the normalized SQLite catalog directly
python -m upgrade_atlas search imghdr
```

When `--format json` is combined with `--output`, report file paths are written to `stderr` so `stdout` remains valid JSON.

| Command | Exit `0` | Exit `2` | Exit `1` |
| --- | --- | --- | --- |
| `scan` | Clean scan (0 removed-module findings) | One or more removed-module findings detected | Invalid arguments, missing path, or unsupported target |
| `demo` | Demo completed and reports written | — | Missing sample directory or runtime error |
| `refresh` | Live fetch, parse, cross-check, and transactional import succeeded | — | Network, HTTP, or HTML parse failure (previous catalog kept intact) |
| `search` | Query executed | — | Database or argument error |

---

## Optional Local Read-Only API

The package includes a read-only FastAPI inspection service in [`src/upgrade_atlas/api.py`](src/upgrade_atlas/api.py) backed by the same SQLite catalog, along with a checked-in OpenAPI 3.1 schema ([`docs/openapi.json`](docs/openapi.json)) and LLM index ([`docs/llms.txt`](docs/llms.txt)).

```bash
python -m pip install -e ".[api]"
uvicorn --factory upgrade_atlas.api:create_app --host 127.0.0.1 --port 8000
```

| Endpoint | Description |
| --- | --- |
| `GET /api/v1/health` | Service version, target release (`3.13`), seeded catalog count (`19`), and snapshot count |
| `GET /api/v1/removals?limit=10&cursor=<token>&q=<text>` | Keyset cursor-paginated listing ordered by `module_name` (`1 <= limit <= 100`; `400 INVALID_CURSOR` on malformed or query-mismatched cursors) |
| `GET /api/v1/removals/{module_name}` | Single verified PEP 594 removal record and related cross-check notes (`404 MODULE_NOT_FOUND` on unknown modules) |

All error responses use a structured `{ "error": { "code", "message" } }` envelope and never expose tracebacks or local filesystem paths.

---

## Architecture

Network fetching is isolated in `fetcher.py` (allowlisted official URLs, descriptive User-Agent, timeout, bounded retries, local cache). Structural HTML parsing and PEP 594 Table 1 cross-checking live in `parser.py` and never touch the network. Frozen Pydantic v2 models in [`src/upgrade_atlas/models.py`](src/upgrade_atlas/models.py) validate seed JSON, parsed records, and SQLite hydration boundaries.

```mermaid
flowchart LR
    A["Official Docs<br/>(3.13 What's New + PEP 594)"] -->|fetcher.py<br/>allowlist + cache| B["parser.py<br/>structural extraction &amp; cross-check"]
    B -->|models.py<br/>Pydantic v2| C[("SQLite Catalog<br/>(versioned schema, FKs ON)")]
    S["Reviewed Offline Seed<br/>(pep594_seed.json)"] -->|models.py| C
    D["Selected .py Files"] -->|scanner.py<br/>pure ast.parse| E["Findings + Warnings"]
    C --> E
    E --> F["reporter.py<br/>CLI · JSON · Self-contained HTML"]
    C --> G["api.py (optional)<br/>Read-only FastAPI + OpenAPI 3.1"]
```

### Normalized SQLite Schema

Full DDL and query reference: [`docs/schema.sql`](docs/schema.sql).

```mermaid
erDiagram
    source_snapshots ||--o{ removal_records : "whatsnew_snapshot_id / pep_snapshot_id"
    source_snapshots ||--o{ crosscheck_notes : "snapshot_id"
    removal_records ||--o{ scan_findings : "removal_record_id"
    scan_runs ||--o{ scan_findings : "scan_run_id"
    schema_migrations {
        int version PK
        text applied_utc
    }
    source_snapshots {
        int id PK
        text source_kind
        text url
        text fetched_utc
        text content_sha256
    }
    removal_records {
        int id PK
        text module_name
        text deprecated_in
        text removed_in
        text whatsnew_url
        text pep_url
    }
    crosscheck_notes {
        int id PK
        text category
        text module_name
        text detail
    }
    scan_runs {
        int id PK
        text scanned_utc
        text target_release
        text root_label
        int files_scanned
        int findings_count
    }
    scan_findings {
        int id PK
        int scan_run_id FK
        int removal_record_id FK
        text relative_path
        int line_number
        text module_name
        text confidence
    }
```

#### Example SQL Query

Group findings from the latest scan by removed module, count possible local-shadowing cases, and join back to official PEP 594 anchors:

```sql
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
```

---

## Engineering Trade-Offs

- **Static AST inspection with shadowing warnings vs. runtime import resolution:** Upgrade Atlas parses source files strictly with `ast.parse` and never executes scanned code. That keeps scans safe on untrusted repositories and independent of installed environments, at the cost of not knowing runtime `sys.path` precedence. When a scanned directory contains a local `pipes.py` alongside `import pipes`, Upgrade Atlas reports the finding at **`medium` confidence** with a `local_shadowing` warning instead of silently dropping it or asserting it is definitely stdlib.
- **Frozen Pydantic v2 boundary validation + SQLite transactions vs. plain dicts:** Every seed row, parsed upstream record, and DB hydration payload passes strict schema validation (`extra="forbid"`, HTTPS URL scheme checks, positive line bounds), and catalog imports run inside a transaction so a parse or constraint failure leaves the previous SQLite catalog intact.

---

## Verification & Evaluation

Run static checks and the offline test suite locally (matches CI on Python 3.12 and 3.13):

```bash
python -m ruff check .
python -m ruff format --check .
python -m mypy src tests
python -m pytest -q
```

- **Static gates:** `mypy --strict src tests` passes with zero overrides across all package and test modules; `ruff check .` and `ruff format --check .` enforce lint and formatting across `src` and `tests`.
- **Offline test suite (`tests/` — 65 tests):** Runs with zero network calls against synthetic structural HTML fixtures, malformed/duplicated markup, Pydantic boundary rejection, SQLite transactional rollback, AST edge cases, HTML escaping, CLI `--format json`, env-var defaults, exit codes, and Hypothesis property checks for API cursor partition completeness/disjointness and OpenAPI contract parity.
- **Live fetch verification (`python -m upgrade_atlas refresh`):** Executed against `https://docs.python.org/3.13/whatsnew/3.13.html` and `https://peps.python.org/pep-0594/`. Both sources yielded the same **19 Python 3.13 removals** (`aifc`, `audioop`, `cgi`, `cgitb`, `chunk`, `crypt`, `imghdr`, `mailcap`, `msilib`, `nis`, `nntplib`, `ossaudiodev`, `pipes`, `sndhdr`, `spwd`, `sunau`, `telnetlib`, `uu`, `xdrlib`), while surfacing **4 cross-check notes**:
  - 3 earlier PEP 594 Table 1 removals (`asynchat`, `asyncore`, `smtpd` removed in Python 3.12, excluded from the 3.13 set)
  - 1 private companion C extension (`_crypt` mentioned alongside `crypt` in What's New, not a standalone Table 1 row)

### Evaluation on the Labeled Synthetic Corpus

[`tests/fixtures/labeled_corpus/`](tests/fixtures/labeled_corpus/) contains **10 synthetic Python files** (clean control, aliased and comma-separated imports, absolute `from ... import ...`, relative `from . import imghdr`, a syntax error, a dynamic import, and one local shadowing case) with ground truth in [`manifest.json`](tests/fixtures/labeled_corpus/manifest.json).

| Metric | All Findings (`high` + `medium`) | `high` Confidence Only |
| --- | --- | --- |
| Expected true stdlib removals | 6 | 6 |
| Observed findings | 7 | 6 |
| True positives (TP) | 6 | 6 |
| False positives (FP) | 1 (`shadow_risk.py:3` — local `pipes.py`) | 0 |
| False negatives (FN) | 0 | 0 |
| Warnings emitted | 3 (`local_shadowing`, `syntax_error`, `dynamic_import`) | — |

**Limits of this evaluation:** The corpus is intentionally small and synthetic (10 files, 6 positive stdlib imports). It validates parser/AST mechanics and demonstrates the local-shadowing false-positive mode, not real-world recall across dynamic plugin systems or generated code.

---

## Limitations & Privacy

- Covers only the **19 Python 3.13 PEP 594 removals** (not earlier 3.12 removals, sub-API deprecations inside surviving modules, or C-API removals).
- Dynamic imports (`importlib.import_module(...)`, `__import__(...)`) emit warnings rather than resolved findings because their target strings may be computed at runtime.
- Local shadowing detection inspects files inside the scanned target tree; external `PYTHONPATH` entries are not inspected.
- Official facts and anchors come from the [Python 3.13 What's New PEP 594 section](https://docs.python.org/3.13/whatsnew/3.13.html#pep-594-remove-dead-batteries-from-the-standard-library) and [PEP 594, Table 1](https://peps.python.org/pep-0594/#deprecation-schedule). Full upstream HTML pages are never committed.
- Scanned files stay local, are never executed or uploaded, and reports store only paths relative to the selected target directory.
