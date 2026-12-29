"""Offline tests for structural HTML parsing and PEP 594 Table 1 cross-checking."""

from __future__ import annotations

from pathlib import Path

import pytest

from upgrade_atlas.fetcher import FetchError, fetch_official_document
from upgrade_atlas.parser import (
    ParseError,
    build_crosschecked_catalog,
    parse_pep594_table1,
    parse_whatsnew_313,
)

FIXTURES = Path(__file__).parent / "fixtures"

EXPECTED_19 = {
    "aifc",
    "audioop",
    "cgi",
    "cgitb",
    "chunk",
    "crypt",
    "imghdr",
    "mailcap",
    "msilib",
    "nis",
    "nntplib",
    "ossaudiodev",
    "pipes",
    "sndhdr",
    "spwd",
    "sunau",
    "telnetlib",
    "uu",
    "xdrlib",
}


def test_parse_whatsnew_and_crosscheck_19_modules() -> None:
    wn_html = (FIXTURES / "whatsnew_313_fixture.html").read_text(encoding="utf-8")
    pep_html = (FIXTURES / "pep594_fixture.html").read_text(encoding="utf-8")

    catalog = build_crosschecked_catalog(wn_html, pep_html)
    modules = {rec.module_name for rec in catalog.records}

    assert len(catalog.records) == 19
    assert modules == EXPECTED_19
    assert catalog.whatsnew_count == 19
    assert catalog.pep594_target_count == 19
    assert catalog.pep594_earlier_count == 3

    # Replacement modules mentioned in prose (hashlib, mimetypes, subprocess, base64, email) must not leak in.
    for replacement in ("hashlib", "mimetypes", "subprocess", "base64", "email"):
        assert replacement not in modules

    # Earlier 3.12 removals must be excluded and explicitly recorded in cross-check notes.
    earlier = {n.module_name for n in catalog.notes if n.category == "earlier_removal_excluded"}
    assert earlier == {"asynchat", "asyncore", "smtpd"}

    # Private `_crypt` extension mentioned in What's New is surfaced explicitly.
    private_notes = {
        n.module_name for n in catalog.notes if n.category == "private_companion_extension"
    }
    assert private_notes == {"_crypt"}

    # Verify non-trivial anchor resolution for `uu`.
    uu_rec = next(r for r in catalog.records if r.module_name == "uu")
    assert uu_rec.pep_anchor == "uu-and-the-uu-encoding"
    assert uu_rec.pep_url.endswith("#uu-and-the-uu-encoding")


def test_duplicated_markup_counts_each_module_once() -> None:
    dup_html = (FIXTURES / "duplicated_whatsnew.html").read_text(encoding="utf-8")
    entries, _ = parse_whatsnew_313(dup_html)
    names = [e.module_name for e in entries]
    assert names == ["cgi", "cgitb", "imghdr"]


def test_malformed_and_empty_markup_raise_parse_error() -> None:
    malformed = (FIXTURES / "malformed_whatsnew.html").read_text(encoding="utf-8")
    with pytest.raises(ParseError):
        parse_whatsnew_313(malformed)

    with pytest.raises(ParseError):
        parse_whatsnew_313("")

    with pytest.raises(ParseError):
        parse_pep594_table1("<html><body><p>no table</p></body></html>")


def test_crosscheck_surfaces_discrepancies_explicitly() -> None:
    dup_html = (FIXTURES / "duplicated_whatsnew.html").read_text(encoding="utf-8")
    pep_html = (FIXTURES / "pep594_fixture.html").read_text(encoding="utf-8")
    catalog = build_crosschecked_catalog(dup_html, pep_html)
    # Only cgi, cgitb, imghdr overlap; the remaining 16 in PEP 594 Table 1 appear as discrepancies.
    assert len(catalog.records) == 3
    pep_only = [n for n in catalog.notes if n.category == "discrepancy_pep_only"]
    assert len(pep_only) == 16


def test_fetcher_rejects_disallowed_url() -> None:
    with pytest.raises(FetchError):
        fetch_official_document("https://example.com/not-allowed", "other")
