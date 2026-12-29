# Upgrade Atlas

[![CI](https://github.com/spicyfood2/upgrade-atlas/actions/workflows/ci.yml/badge.svg)](https://github.com/spicyfood2/upgrade-atlas/actions/workflows/ci.yml)

A targeted Python 3.12 → 3.13 migration checker that extracts the 19 PEP 594 standard-library removals from official Python documentation into a normalized SQLite catalog, scans selected Python files with `ast` without executing them, and links each flagged import back to its file, line, and official source.

> **Scope:** Upgrade Atlas is a targeted PEP 594 checker for the 19 modules removed in Python 3.13. It cannot certify complete Python 3.13 compatibility, third-party wheel support, C-API changes, or runtime behavior.

![Upgrade Atlas HTML migration report from the offline demo run on synthetic sample files](docs/assets/report-screenshot.png)

*Screenshot captured from `python -m upgrade_atlas demo` on the synthetic files in [`examples/sample/`](examples/sample/). View the generated HTML source in [`examples/sample_report.html`](examples/sample_report.html).*

---

## Quickstart (Offline, Under 1 Minute)

**Requirements:** Python 3.12+ (`beautifulsoup4` for HTML parsing, `pytest` for tests).

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install --no-deps -e .

python -m upgrade_atlas demo
```

`demo` loads the reviewed offline PEP 594 seed into `out/demo_catalog.sqlite3`, scans the synthetic project in `examples/sample/`, prints a concise CLI report, and writes self-contained `out/report.html` and `out/report.json`.

---

## Commands & Exit Codes

```bash
# 1. Run the offline demo (synthetic sample -> out/report.html + out/report.json)
python -m upgrade_atlas demo

# 2. Refresh the SQLite catalog from live official Python 3.13 docs & PEP 594 Table 1
python -m upgrade_atlas refresh

# 3. Scan a deliberately affected sample (writes HTML + JSON reports)
python -m upgrade_atlas scan examples/sample --target 3.13 --output out

# 4. Scan the clean control sample (0 findings)
python -m upgrade_atlas scan examples/clean_sample --target 3.13

# 5. Query the normalized SQLite catalog directly
python -m upgrade_atlas search imghdr

# 6. Run the offline test suite
python -m pytest -q
```

| Command | Exit `0` | Exit `2` | Exit `1` |
| --- | --- | --- | --- |
| `scan` | Clean scan (0 removed-module findings) | One or more removed-module findings detected | Invalid arguments, missing path, or unsupported target |
| `demo` | Demo completed and reports written | — | Missing sample directory or runtime error |
| `refresh` | Live fetch, parse, cross-check, and transactional import succeeded | — | Network, HTTP, or HTML parse failure (previous catalog kept intact) |
| `search` | Query executed | — | Database or argument error |

---

## Architecture

Network fetching is isolated in `fetcher.py` (allowlisted official URLs, descriptive User-Agent, timeout, bounded retries, local cache). Structural HTML extraction and PEP 594 Table 1 cross-checking live in `parser.py` and never touch the network.

```mermaid
flowchart LR
    A["Official Docs<br/>(3.13 What's New + PEP 594)"] -->|fetcher.py<br/>allowlist + cache| B["parser.py<br/>structural headings, lists &amp; Table 1"]
    B -->|cross-check &amp; transaction| C[("SQLite Catalog<br/>(versioned schema, FKs ON)")]
    S["Reviewed Offline Seed<br/>(pep594_seed.json)"] -->|offline demo| C
    D["Selected .py Files"] -->|scanner.py<br/>pure ast.parse| E["Findings + Warnings"]
    C --> E
    E --> F["reporter.py<br/>CLI · JSON · Self-contained HTML"]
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

## Design Trade-Off

**Static AST inspection with shadowing warnings vs. runtime import resolution.**  
Upgrade Atlas parses source files strictly with `ast.parse` and never executes scanned code. That keeps scans safe on untrusted repositories and independent of a project's installed environment, at the cost of not knowing exact runtime `sys.path` precedence. When a scanned directory contains a local `pipes.py` alongside `import pipes`, Upgrade Atlas still surfaces the finding at **`medium` confidence** with a `local_shadowing` warning instead of silently dropping it or pretending it is definitely a stdlib import.

---

## Verification & Evaluation

### Offline Tests vs. Live Fetch Evidence

- **Offline test suite (`tests/`):** Runs with zero network calls against small synthetic structural HTML fixtures, malformed/duplicated markup, SQLite rollback and idempotency checks, AST edge cases, HTML escaping, and CLI exit codes.
- **Live fetch verification (`python -m upgrade_atlas refresh`):** Executed against `https://docs.python.org/3.13/whatsnew/3.13.html` and `https://peps.python.org/pep-0594/`. Both sources yielded the exact same **19 Python 3.13 removals** (`aifc`, `audioop`, `cgi`, `cgitb`, `chunk`, `crypt`, `imghdr`, `mailcap`, `msilib`, `nis`, `nntplib`, `ossaudiodev`, `pipes`, `sndhdr`, `spwd`, `sunau`, `telnetlib`, `uu`, `xdrlib`), while explicitly surfacing **4 cross-check notes**:
  - 3 earlier PEP 594 Table 1 removals (`asynchat`, `asyncore`, `smtpd` removed in Python 3.12, excluded from the 3.13 set)
  - 1 private companion C extension (`_crypt` mentioned alongside `crypt` in What's New, not a standalone Table 1 row)

### Evaluation on the Manually Labeled Tiny Corpus

[`tests/fixtures/labeled_corpus/`](tests/fixtures/labeled_corpus/) contains **10 synthetic Python files** (including a clean control, aliased and comma-separated imports, absolute `from ... import ...`, relative `from . import imghdr`, a syntax error, a dynamic import, and one local shadowing case) with ground truth in [`manifest.json`](tests/fixtures/labeled_corpus/manifest.json).

| Metric | All Findings (`high` + `medium`) | `high` Confidence Only |
| --- | --- | --- |
| Expected true stdlib removals | 6 | 6 |
| Observed findings | 7 | 6 |
| True positives (TP) | 6 | 6 |
| False positives (FP) | 1 (`shadow_risk.py:3` — local `pipes.py`) | 0 |
| False negatives (FN) | 0 | 0 |
| Warnings emitted | 3 (`local_shadowing`, `syntax_error`, `dynamic_import`) | — |

**Limits of this evaluation:** The corpus is intentionally small and synthetic (10 files, 6 positive stdlib imports). It validates parser/AST mechanics and makes the local-shadowing false-positive mode explicit, not real-world recall across dynamic plugin systems or generated code.

---

## Limitations

- Covers only the **19 Python 3.13 PEP 594 removals** (not earlier 3.12 removals, sub-API deprecations inside surviving modules, or C-API removals).
- Dynamic imports (`importlib.import_module(...)`, `__import__(...)`) emit warnings rather than resolved findings because their target strings may be computed at runtime.
- Local shadowing detection inspects files inside the scanned target tree; packages installed in external `PYTHONPATH` entries are not inspected.
- Does not invent or recommend third-party replacement packages beyond linking directly to the official Python 3.13 release notes and PEP 594.

---

## Provenance & Privacy

- **Official sources:** Facts and anchors are extracted from the [Python 3.13 What's New PEP 594 section](https://docs.python.org/3.13/whatsnew/3.13.html#pep-594-remove-dead-batteries-from-the-standard-library) and [PEP 594, Table 1](https://peps.python.org/pep-0594/#deprecation-schedule). Full upstream HTML pages are never committed to this repository.
- **Privacy:** Scanned files stay strictly local, are never executed or uploaded, and reports store only paths relative to the selected target directory (never absolute filesystem paths).

---

## Next Upgrade

Extend the versioned SQLite catalog and CLI `--target` flag to track multi-release deprecation and removal timelines (for example, Python 3.12 → 3.14) with per-release migration summaries.
