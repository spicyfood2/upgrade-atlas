"""Structural HTML parsers for Python 3.13 What's New and PEP 594 Table 1.

Parsing is completely decoupled from network fetching. Both parsers locate
specific structural headings, direct lists, tables, and anchors rather than
scraping every <code> tag on the page.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from bs4 import BeautifulSoup, Tag
from pydantic import ValidationError

from upgrade_atlas import PEP_594_URL, TARGET_RELEASE, WHATSNEW_313_URL
from upgrade_atlas.models import (
    CrossCheckNote as CrossCheckNote,
    RemovalRecord as RemovalRecord,
)

MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
WHATSNEW_SECTION_IDS = (
    "pep-594-remove-dead-batteries-from-the-standard-library",
    "whatsnew313-pep594",
)


class ParseError(ValueError):
    """Raised when expected documentation structure is missing or malformed."""


@dataclass(frozen=True)
class WhatsNewEntry:
    """One module extracted from the Python 3.13 What's New PEP 594 section."""

    module_name: str
    section_anchor: str
    whatsnew_url: str
    summary_fact: str


@dataclass(frozen=True)
class Pep594Row:
    """One row from PEP 594 Table 1 (Proposed modules deprecations)."""

    module_name: str
    deprecated_in: str
    removed_in: str
    pep_anchor: str
    pep_url: str


@dataclass(frozen=True)
class ParsedCatalog:
    """Result of parsing and cross-checking both official sources."""

    records: tuple[RemovalRecord, ...]
    notes: tuple[CrossCheckNote, ...]
    whatsnew_count: int
    pep594_target_count: int
    pep594_earlier_count: int


def _normalize_ws(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text).strip()
    return re.sub(r"\s+([,.;:])", r"\1", collapsed)


def _find_whatsnew_pep594_section(soup: BeautifulSoup) -> tuple[Tag, str]:
    """Locate the detailed PEP 594 removal section via structural IDs or heading text."""
    for sec_id in WHATSNEW_SECTION_IDS:
        sec = soup.find("section", id=sec_id)
        if isinstance(sec, Tag):
            return sec, sec_id
        marker = soup.find(id=sec_id)
        if isinstance(marker, Tag):
            parent_sec = marker.find_parent("section")
            if isinstance(parent_sec, Tag):
                anchor = str(parent_sec.get("id") or sec_id)
                return parent_sec, anchor

    for heading in soup.find_all(["h2", "h3"]):
        if not isinstance(heading, Tag):
            continue
        htext = _normalize_ws(heading.get_text(" ", strip=True)).lower()
        if "pep 594" in htext and ("dead batteries" in htext or "remove" in htext):
            parent_sec = heading.find_parent("section")
            if isinstance(parent_sec, Tag):
                anchor = str(parent_sec.get("id") or "whatsnew313-pep594")
                return parent_sec, anchor

    raise ParseError(
        "Could not locate the detailed PEP 594 section in Python 3.13 What's New HTML."
    )


def _extract_subject_modules(paragraph: Tag) -> tuple[list[str], list[str]]:
    """Extract removed module names from the leading subject clause of a list item <p>.

    In the 3.13 release notes, some items list two removed modules (`cgi` and `cgitb`),
    one lists a private companion extension (`crypt` and the private `_crypt` extension),
    and several follow the removed module name with a colon or comma before naming
    replacement stdlib modules (`mailcap: Use the mimetypes module instead`). Stopping
    at the first `:`, `,`, or `.` prevents replacement modules from being misclassified
    as removed modules.
    """
    public_modules: list[str] = []
    private_modules: list[str] = []

    for child in paragraph.children:
        code_tag: Tag | None = None
        if isinstance(child, Tag) and child.name == "code":
            code_tag = child
        elif isinstance(child, Tag) and child.name == "a":
            nested_code = child.find("code")
            if isinstance(nested_code, Tag):
                code_tag = nested_code

        if code_tag is not None:
            classes = set(code_tag.get("class") or [])
            if classes and "py-mod" not in classes and "literal" not in classes:
                continue
            token = _normalize_ws(code_tag.get_text())
            if not MODULE_NAME_RE.match(token):
                continue
            if token.startswith("_"):
                if token not in private_modules:
                    private_modules.append(token)
            else:
                if token not in public_modules:
                    public_modules.append(token)
        else:
            raw_text = child.get_text() if isinstance(child, Tag) else str(child)
            if any(sep in raw_text for sep in (":", ",", ".")):
                break

    return public_modules, private_modules


def parse_whatsnew_313(
    html: str,
    *,
    base_url: str = WHATSNEW_313_URL,
) -> tuple[list[WhatsNewEntry], list[str]]:
    """Parse the detailed PEP 594 removal list from Python 3.13 What's New HTML.

    Returns (public_entries, private_companion_modules). Each module is counted once.
    """
    if not html or not html.strip():
        raise ParseError("What's New HTML input is empty.")

    soup = BeautifulSoup(html, "html.parser")
    section, anchor = _find_whatsnew_pep594_section(soup)

    direct_lists = section.find_all("ul", recursive=False)
    if not direct_lists:
        raise ParseError("PEP 594 section does not contain a top-level removal list.")

    seen_public: dict[str, WhatsNewEntry] = {}
    private_companions: list[str] = []
    section_url = f"{base_url}#{anchor}"

    for ul in direct_lists:
        for li in ul.find_all("li", recursive=False):
            first_p = li.find("p", recursive=False)
            if first_p is None:
                continue
            pub_mods, priv_mods = _extract_subject_modules(first_p)
            for priv in priv_mods:
                if priv not in private_companions:
                    private_companions.append(priv)
            for mod in pub_mods:
                if mod not in seen_public:
                    seen_public[mod] = WhatsNewEntry(
                        module_name=mod,
                        section_anchor=anchor,
                        whatsnew_url=section_url,
                        summary_fact=(
                            f"Removed from the Python {TARGET_RELEASE} standard library under PEP 594 "
                            "(deprecated in Python 3.11)."
                        ),
                    )

    if not seen_public:
        raise ParseError("No PEP 594 removed modules were extracted from What's New HTML.")

    entries = [seen_public[name] for name in sorted(seen_public)]
    return entries, sorted(private_companions)


def _find_pep594_table1(soup: BeautifulSoup) -> Tag:
    """Locate PEP 594 Table 1 (Proposed modules deprecations)."""
    for table in soup.find_all("table"):
        if not isinstance(table, Tag):
            continue
        caption = table.find("caption")
        if isinstance(caption, Tag):
            ctext = _normalize_ws(caption.get_text(" ", strip=True)).lower()
            if "table 1" in ctext or "proposed modules deprecations" in ctext:
                return table

    # Fallback: match by exact header columns if caption is absent in simplified HTML.
    for table in soup.find_all("table"):
        if not isinstance(table, Tag):
            continue
        headers = [
            _normalize_ws(th.get_text(" ", strip=True)).lower() for th in table.find_all("th")
        ]
        if "module" in headers and "to be removed" in headers:
            return table

    raise ParseError("Could not locate Table 1 (Proposed modules deprecations) in PEP 594 HTML.")


def _index_pep_section_anchors(soup: BeautifulSoup) -> dict[str, str]:
    """Map PEP 594 module names to their actual section IDs (e.g., uu -> uu-and-the-uu-encoding)."""
    anchors: dict[str, str] = {}
    for sec in soup.find_all("section"):
        sec_id = sec.get("id")
        if not sec_id:
            continue
        sec_id_str = str(sec_id)
        anchors[sec_id_str.lower()] = sec_id_str
        heading = sec.find(["h2", "h3", "h4"])
        if heading is not None:
            htext = _normalize_ws(heading.get_text(" ", strip=True)).lower()
            first_word = htext.split()[0] if htext else ""
            if MODULE_NAME_RE.match(first_word) and first_word not in anchors:
                anchors[first_word] = sec_id_str
    return anchors


def parse_pep594_table1(
    html: str,
    *,
    base_url: str = PEP_594_URL,
) -> list[Pep594Row]:
    """Parse PEP 594 Table 1 into structured rows with release versions and anchors."""
    if not html or not html.strip():
        raise ParseError("PEP 594 HTML input is empty.")

    soup = BeautifulSoup(html, "html.parser")
    table = _find_pep594_table1(soup)
    section_anchors = _index_pep_section_anchors(soup)

    header_row = table.find("tr")
    if not isinstance(header_row, Tag):
        raise ParseError("PEP 594 Table 1 has no rows.")

    headers = [
        _normalize_ws(cell.get_text(" ", strip=True)).lower()
        for cell in header_row.find_all(["th", "td"])
    ]
    try:
        mod_idx = headers.index("module")
        dep_idx = headers.index("deprecated in")
        rem_idx = headers.index("to be removed")
    except ValueError as exc:
        raise ParseError(
            f"PEP 594 Table 1 is missing required columns (found: {headers})."
        ) from exc

    rows_by_mod: dict[str, Pep594Row] = {}
    for tr in table.find_all("tr")[1:]:
        cells = [_normalize_ws(td.get_text(" ", strip=True)) for td in tr.find_all(["td", "th"])]
        if len(cells) <= max(mod_idx, dep_idx, rem_idx):
            continue
        mod = cells[mod_idx]
        if not MODULE_NAME_RE.match(mod):
            continue
        dep = cells[dep_idx]
        rem = cells[rem_idx]
        anchor = section_anchors.get(mod.lower(), "deprecation-schedule")
        if mod not in rows_by_mod:
            rows_by_mod[mod] = Pep594Row(
                module_name=mod,
                deprecated_in=dep,
                removed_in=rem,
                pep_anchor=anchor,
                pep_url=f"{base_url}#{anchor}",
            )

    if not rows_by_mod:
        raise ParseError("PEP 594 Table 1 yielded zero module rows.")

    return [rows_by_mod[name] for name in sorted(rows_by_mod)]


def build_crosschecked_catalog(
    whatsnew_html: str,
    pep594_html: str,
    *,
    target_release: str = TARGET_RELEASE,
    whatsnew_base_url: str = WHATSNEW_313_URL,
    pep594_base_url: str = PEP_594_URL,
) -> ParsedCatalog:
    """Parse both official pages and cross-check the 3.13 PEP 594 removal set."""
    wn_entries, private_companions = parse_whatsnew_313(whatsnew_html, base_url=whatsnew_base_url)
    pep_rows = parse_pep594_table1(pep594_html, base_url=pep594_base_url)

    wn_map = {e.module_name: e for e in wn_entries}
    pep_target = {r.module_name: r for r in pep_rows if r.removed_in == target_release}
    pep_earlier = {r.module_name: r for r in pep_rows if r.removed_in != target_release}

    notes: list[CrossCheckNote] = []
    records: list[RemovalRecord] = []

    try:
        for mod, row in sorted(pep_earlier.items()):
            notes.append(
                CrossCheckNote(
                    category="earlier_removal_excluded",
                    module_name=mod,
                    detail=(
                        f"Listed in PEP 594 Table 1 with removal in Python {row.removed_in} "
                        f"(deprecated in {row.deprecated_in}); excluded from the Python {target_release} set."
                    ),
                    source_url=row.pep_url,
                )
            )

        wn_anchor = wn_entries[0].section_anchor if wn_entries else WHATSNEW_SECTION_IDS[0]
        for priv in private_companions:
            notes.append(
                CrossCheckNote(
                    category="private_companion_extension",
                    module_name=priv,
                    detail=(
                        f"Mentioned alongside public module removals in Python {target_release} What's New "
                        "as a private C extension; not listed as a separate row in PEP 594 Table 1."
                    ),
                    source_url=f"{whatsnew_base_url}#{wn_anchor}",
                )
            )

        only_in_whatsnew = sorted(set(wn_map) - set(pep_target))
        for mod in only_in_whatsnew:
            notes.append(
                CrossCheckNote(
                    category="discrepancy_whatsnew_only",
                    module_name=mod,
                    detail=(
                        f"Present in What's New {target_release} PEP 594 section but absent from "
                        f"PEP 594 Table 1 ({target_release} rows)."
                    ),
                    source_url=wn_map[mod].whatsnew_url,
                )
            )

        only_in_pep = sorted(set(pep_target) - set(wn_map))
        for mod in only_in_pep:
            notes.append(
                CrossCheckNote(
                    category="discrepancy_pep_only",
                    module_name=mod,
                    detail=(
                        f"Present in PEP 594 Table 1 ({target_release}) but absent from "
                        f"What's New {target_release} PEP 594 section."
                    ),
                    source_url=pep_target[mod].pep_url,
                )
            )

        for mod in sorted(set(wn_map) & set(pep_target)):
            wn = wn_map[mod]
            pep = pep_target[mod]
            records.append(
                RemovalRecord(
                    module_name=mod,
                    deprecated_in=pep.deprecated_in,
                    removed_in=pep.removed_in,
                    whatsnew_anchor=wn.section_anchor,
                    whatsnew_url=wn.whatsnew_url,
                    pep_anchor=pep.pep_anchor,
                    pep_url=pep.pep_url,
                    summary_fact=(
                        f"Deprecated in Python {pep.deprecated_in} and removed in Python {pep.removed_in} "
                        "under PEP 594."
                    ),
                    verified_in_both=True,
                )
            )
    except ValidationError as exc:
        raise ParseError(f"Parsed catalog failed boundary validation: {exc}") from exc

    if not records:
        raise ParseError(
            f"Cross-check produced zero verified {target_release} PEP 594 removal records."
        )

    return ParsedCatalog(
        records=tuple(records),
        notes=tuple(notes),
        whatsnew_count=len(wn_entries),
        pep594_target_count=len(pep_target),
        pep594_earlier_count=len(pep_earlier),
    )
