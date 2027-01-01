"""Report formatters (CLI text, JSON, and self-contained HTML) for Upgrade Atlas."""

from __future__ import annotations

import html
import json
from collections import Counter
from typing import Sequence
from urllib.parse import urlparse

from upgrade_atlas.db import SnapshotInfo
from upgrade_atlas.parser import CrossCheckNote
from upgrade_atlas.scanner import ScanResult


def _safe_href(url: str) -> str:
    """Validate HTTP(S) URL scheme before HTML-escaping to block javascript:/data: links."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        return "#"
    return html.escape(cleaned, quote=True)


def format_cli_report(
    result: ScanResult,
    *,
    catalog_size: int,
    notes: Sequence[CrossCheckNote] = (),
) -> str:
    """Render a concise plain-text summary for terminal use."""
    lines = [
        f"Upgrade Atlas · Python 3.12 -> {result.target_release} (PEP 594 targeted check)",
        f"Target: {result.root_label} | Files scanned: {result.files_scanned} | Catalog: {catalog_size} PEP 594 removals",
        f"Findings: {len(result.findings)} | Warnings: {len(result.warnings)}",
    ]

    if result.findings:
        lines.append("")
        lines.append("Removed stdlib imports:")
        for f in result.findings:
            tag = "HIGH" if f.confidence == "high" else "MED (possible local shadow)"
            lines.append(
                f"  - {f.file}:{f.line} [{tag}] module={f.module} (removed in {f.affected_release})"
            )
            lines.append(f"      code: {f.statement}")
            lines.append(f"      docs: {f.whatsnew_url}")
            lines.append(f"      pep : {f.pep_url}")
    else:
        lines.append("")
        lines.append("No PEP 594 removed standard-library imports detected in scanned files.")

    if result.warnings:
        lines.append("")
        lines.append("Warnings:")
        for w in result.warnings:
            loc = f"{w.file}:{w.line}" if w.line is not None else w.file
            lines.append(f"  - {loc} [{w.kind}] {w.message}")

    if notes:
        lines.append("")
        lines.append(f"Catalog cross-check notes ({len(notes)}):")
        for n in notes:
            lines.append(f"  - [{n.category}] {n.module_name}: {n.detail}")

    lines.append("")
    lines.append(
        f"Scope note: Targeted checker for the {catalog_size} Python {result.target_release} "
        f"PEP 594 stdlib removals only; does not certify full Python {result.target_release} compatibility."
    )
    return "\n".join(lines)


def format_json_report(
    result: ScanResult,
    *,
    catalog_size: int,
    snapshots: Sequence[SnapshotInfo] = (),
    notes: Sequence[CrossCheckNote] = (),
) -> str:
    """Serialize the scan result and catalog provenance as deterministic JSON."""
    payload = {
        "tool": "upgrade-atlas",
        "scope": (
            f"Python 3.12 -> {result.target_release} PEP 594 removed stdlib modules "
            f"({catalog_size}-module group)"
        ),
        "catalog_size": catalog_size,
        "snapshots": [
            {
                "source_kind": s.source_kind,
                "url": s.url,
                "fetched_utc": s.fetched_utc,
                "content_sha256": s.content_sha256,
            }
            for s in snapshots
        ],
        "crosscheck_notes": [
            {
                "category": n.category,
                "module_name": n.module_name,
                "detail": n.detail,
                "source_url": n.source_url,
            }
            for n in notes
        ],
        "scan": result.to_dict(),
    }
    return json.dumps(payload, indent=2) + "\n"


def _build_findings_chart_svg(result: ScanResult) -> str:
    """Build an inline SVG horizontal bar chart derived directly from scan findings."""
    counts = Counter(f.module for f in result.findings)
    if not counts:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 84" width="640" height="84" '
            'role="img" aria-label="No PEP 594 findings detected">'
            '<rect width="640" height="84" rx="10" fill="#0d1b24" stroke="#26424d"/>'
            '<text x="24" y="48" fill="#89e8c3" font-family="Segoe UI, system-ui, sans-serif" font-size="15">'
            "0 removed PEP 594 stdlib imports detected in this scan."
            "</text></svg>"
        )

    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    max_val = max(v for _, v in ordered)
    row_h = 34
    pad_top = 34
    height = pad_top + len(ordered) * row_h + 18
    bar_x = 148
    max_bar_w = 420

    rows_svg: list[str] = []
    for idx, (mod, cnt) in enumerate(ordered):
        y = pad_top + idx * row_h
        bar_w = max(14, round(max_bar_w * (cnt / max_val)))
        esc_mod = html.escape(mod)
        rows_svg.append(
            f'<text x="136" y="{y + 18}" text-anchor="end" fill="#dceef2" '
            f'font-family="Consolas, monospace" font-size="13">{esc_mod}</text>'
            f'<rect x="{bar_x}" y="{y + 4}" width="{bar_w}" height="18" rx="4" fill="#f3b863"/>'
            f'<text x="{bar_x + bar_w + 10}" y="{y + 18}" fill="#f8d79b" '
            f'font-family="Segoe UI, system-ui, sans-serif" font-size="13" font-weight="600">{cnt}</text>'
        )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 {height}" width="640" height="{height}" '
        f'role="img" aria-label="Detected PEP 594 imports grouped by module">'
        f'<rect width="640" height="{height}" rx="10" fill="#0d1b24" stroke="#26424d"/>'
        f'<text x="20" y="22" fill="#9fc0ca" font-family="Segoe UI, system-ui, sans-serif" '
        f'font-size="13" font-weight="600">Detected imports by removed module</text>'
        + "".join(rows_svg)
        + "</svg>"
    )


def format_html_report(
    result: ScanResult,
    *,
    catalog_size: int,
    snapshots: Sequence[SnapshotInfo] = (),
    notes: Sequence[CrossCheckNote] = (),
) -> str:
    """Render a self-contained, XSS-safe HTML report with filterable rows and SVG chart."""
    esc_root = html.escape(result.root_label)
    esc_release = html.escape(result.target_release)
    distinct_mods = sorted({f.module for f in result.findings})
    high_count = sum(1 for f in result.findings if f.confidence == "high")
    med_count = sum(1 for f in result.findings if f.confidence == "medium")

    chart_svg = _build_findings_chart_svg(result)

    module_options = ['<option value="">All modules</option>'] + [
        f'<option value="{html.escape(m, quote=True)}">{html.escape(m)}</option>'
        for m in distinct_mods
    ]

    finding_rows: list[str] = []
    for f in result.findings:
        badge_cls = "badge-high" if f.confidence == "high" else "badge-med"
        badge_lbl = "High" if f.confidence == "high" else "Medium (shadow risk)"
        finding_rows.append(
            f'<tr data-module="{html.escape(f.module, quote=True)}" '
            f'data-confidence="{html.escape(f.confidence, quote=True)}">'
            f"<td><code>{html.escape(f.file)}:{f.line}</code></td>"
            f"<td><strong><code>{html.escape(f.module)}</code></strong></td>"
            f'<td><span class="badge {badge_cls}">{badge_lbl}</span></td>'
            f'<td><code>{html.escape(f.statement)}</code><div class="reason">{html.escape(f.reason)}</div></td>'
            f'<td class="links">'
            f'<a href="{_safe_href(f.whatsnew_url)}" rel="noopener noreferrer">3.13 Release Notes</a><br>'
            f'<a href="{_safe_href(f.pep_url)}" rel="noopener noreferrer">PEP 594</a>'
            f"</td>"
            f"</tr>"
        )

    if not finding_rows:
        finding_rows.append(
            '<tr><td colspan="5" class="empty">No removed PEP 594 imports were found in the scanned files.</td></tr>'
        )

    warning_items = "".join(
        f"<li><code>{html.escape(w.file)}{f':{w.line}' if w.line is not None else ''}</code> "
        f'<span class="badge badge-warn">{html.escape(w.kind)}</span> '
        f"{html.escape(w.message)}</li>"
        for w in result.warnings
    )
    warnings_block = (
        f'<section class="card"><h2>Scanner Warnings ({len(result.warnings)})</h2>'
        f'<ul class="list">{warning_items}</ul></section>'
        if result.warnings
        else ""
    )

    note_items = "".join(
        f'<li><span class="badge badge-note">{html.escape(n.category)}</span> '
        f"<code>{html.escape(n.module_name)}</code> — {html.escape(n.detail)} "
        f'(<a href="{_safe_href(n.source_url)}" rel="noopener noreferrer">source</a>)</li>'
        for n in notes
    )
    notes_block = (
        f'<section class="card"><h2>Catalog Cross-Check Notes ({len(notes)})</h2>'
        f'<ul class="list">{note_items}</ul></section>'
        if notes
        else ""
    )

    snap_items = "".join(
        f"<li><strong>{html.escape(s.source_kind)}</strong> — "
        f'<a href="{_safe_href(s.url)}" rel="noopener noreferrer">{html.escape(s.url)}</a> '
        f"(fetched {html.escape(s.fetched_utc)}, sha256 <code>{html.escape(s.content_sha256[:12])}</code>)</li>"
        for s in snapshots
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#081218">
<title>Upgrade Atlas Report — {esc_root} (Python {esc_release})</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #081218;
    --panel: #0e1d26;
    --border: #23404b;
    --text: #e6f4f7;
    --muted: #98b8c2;
    --amber: #f3b863;
    --mint: #68efbb;
    --coral: #ff9287;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 28px 20px 48px;
    background: var(--bg); color: var(--text);
    font: 14px/1.55 "Segoe UI", system-ui, -apple-system, sans-serif;
  }}
  .skip-link {{
    position: absolute; left: -9999px; top: 8px;
    background: var(--mint); color: #081218;
    padding: 8px 12px; border-radius: 8px; font-weight: 600;
  }}
  .skip-link:focus {{ left: 16px; z-index: 10; }}
  .wrap {{ max-width: 1060px; margin: 0 auto; }}
  header {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 20px 24px; margin-bottom: 18px;
  }}
  h1 {{ margin: 0 0 6px; font-size: 22px; color: #f2fbfc; text-wrap: balance; }}
  h2 {{ margin: 0 0 12px; font-size: 16px; color: #d6eef3; scroll-margin-top: 16px; }}
  .sub {{ margin: 0; color: var(--muted); }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px; margin-bottom: 18px;
  }}
  .stat {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 14px 16px;
  }}
  .stat .label {{ font-size: 13px; color: var(--muted); font-weight: 500; }}
  .stat .val {{
    font-size: 26px; font-weight: 700; color: var(--amber);
    margin-top: 2px; font-variant-numeric: tabular-nums;
  }}
  .stat.ok .val {{ color: var(--mint); }}
  .card {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px 20px; margin-bottom: 18px;
  }}
  .chart-wrap, .table-wrap {{ overflow-x: auto; }}
  .chart-wrap svg {{ max-width: 100%; height: auto; display: block; }}
  .controls {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 14px; }}
  input, select {{
    background: #09141b; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 11px; font-size: 13px;
  }}
  select option {{ background-color: #09141b; color: #e6f4f7; }}
  a:focus-visible, input:focus-visible, select:focus-visible {{
    outline: 2px solid var(--mint); outline-offset: 2px;
  }}
  .filter-status {{ margin-left: auto; color: var(--muted); font-size: 12px; font-variant-numeric: tabular-nums; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid #1a323c; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 13px; }}
  code {{
    font-family: Consolas, "SFMono-Regular", monospace;
    background: #09141b; padding: 2px 5px; border-radius: 5px; color: #dff8f2;
    overflow-wrap: anywhere;
  }}
  .reason {{ color: var(--muted); font-size: 12px; margin-top: 5px; }}
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 600; white-space: nowrap;
  }}
  .badge-high {{ background: rgba(255,146,135,.16); color: var(--coral); border: 1px solid rgba(255,146,135,.4); }}
  .badge-med {{ background: rgba(243,184,99,.16); color: var(--amber); border: 1px solid rgba(243,184,99,.4); }}
  .badge-warn {{ background: rgba(243,184,99,.16); color: var(--amber); }}
  .badge-note {{ background: rgba(104,239,187,.14); color: var(--mint); }}
  a {{ color: var(--mint); text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}
  .links {{ white-space: nowrap; }}
  .list {{ margin: 0; padding-left: 18px; }}
  .list li {{ margin-bottom: 7px; }}
  .empty {{ color: var(--mint); text-align: center; padding: 20px; }}
  footer {{ color: var(--muted); font-size: 12px; margin-top: 10px; }}
</style>
</head>
<body>
<a class="skip-link" href="#findings">Skip to findings</a>
<div class="wrap">
  <header>
    <h1>Upgrade Atlas: Python 3.12 → {esc_release} Migration Report</h1>
    <p class="sub">Targeted static AST check for the {catalog_size} PEP 594 standard-library removals on <code translate="no">{esc_root}</code></p>
  </header>

  <main id="main">
  <section class="grid" aria-label="Summary metrics">
    <div class="stat {"ok" if not result.findings else ""}"><div class="label">Findings</div><div class="val">{len(result.findings)}</div></div>
    <div class="stat"><div class="label">High / Shadow risk</div><div class="val">{high_count} / {med_count}</div></div>
    <div class="stat ok"><div class="label">Files scanned</div><div class="val">{result.files_scanned}</div></div>
    <div class="stat"><div class="label">Warnings</div><div class="val">{len(result.warnings)}</div></div>
  </section>

  <section class="card">
    <h2>Findings Distribution</h2>
    <div class="chart-wrap">{chart_svg}</div>
  </section>

  <section class="card" id="findings">
    <h2>Affected Imports ({len(result.findings)})</h2>
    <div class="controls">
      <input id="q" type="search" placeholder="Filter by file, module, or code…" aria-label="Filter findings" autocomplete="off" spellcheck="false">
      <select id="modFilter" aria-label="Filter by module">{"".join(module_options)}</select>
      <select id="confFilter" aria-label="Filter by confidence">
        <option value="">All confidence levels</option>
        <option value="high">High</option>
        <option value="medium">Medium (shadow risk)</option>
      </select>
      <span id="filterStatus" class="filter-status" aria-live="polite"></span>
    </div>
    <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Location</th>
          <th>Module</th>
          <th>Confidence</th>
          <th>Statement &amp; Reason</th>
          <th>Official Evidence</th>
        </tr>
      </thead>
      <tbody id="rows">
        {"".join(finding_rows)}
      </tbody>
    </table>
    </div>
  </section>

  {warnings_block}
  {notes_block}

  <section class="card">
    <h2>Catalog Provenance</h2>
    <ul class="list">{snap_items}</ul>
    <footer>Upgrade Atlas is a targeted PEP 594 migration checker for Python 3.12 → {esc_release}. It does not certify complete Python 3.13 compatibility, third-party wheel support, or dynamic runtime imports.</footer>
  </section>
  </main>
</div>
<script>
(function() {{
  const q = document.getElementById('q');
  const mod = document.getElementById('modFilter');
  const conf = document.getElementById('confFilter');
  const status = document.getElementById('filterStatus');
  const rows = Array.from(document.querySelectorAll('#rows tr[data-module]'));
  function apply() {{
    const term = (q.value || '').toLowerCase();
    const m = mod.value;
    const c = conf.value;
    let visible = 0;
    for (const tr of rows) {{
      const okMod = !m || tr.dataset.module === m;
      const okConf = !c || tr.dataset.confidence === c;
      const okText = !term || tr.textContent.toLowerCase().includes(term);
      const show = okMod && okConf && okText;
      tr.style.display = show ? '' : 'none';
      if (show) visible += 1;
    }}
    if (rows.length > 0 && status) {{
      status.textContent = (term || m || c) ? ('Showing ' + visible + ' of ' + rows.length) : '';
    }}
  }}
  q.addEventListener('input', apply);
  mod.addEventListener('change', apply);
  conf.addEventListener('change', apply);
}})();
</script>
</body>
</html>
"""
