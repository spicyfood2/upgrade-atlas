"""Offline tests for structural HTML parsing and PEP 594 Table 1 cross-checking."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given, strategies as st
from pydantic import ValidationError
import pytest

from upgrade_atlas.fetcher import FetchError, fetch_official_document
from upgrade_atlas.models import CrossCheckNote, RemovalRecord, ScanFinding, SourceSnapshot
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


@given(
    scheme=st.sampled_from(["http", "javascript", "data", "file", "ftp", "mailto", ""]),
    host=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyz0123456789.-/",
        min_size=1,
        max_size=24,
    ),
)
def test_models_reject_non_https_urls(scheme: str, host: str) -> None:
    bad_url = f"{scheme}://{host}" if scheme else host
    with pytest.raises(ValidationError):
        RemovalRecord(
            module_name="imghdr",
            deprecated_in="3.11",
            removed_in="3.13",
            whatsnew_anchor="pep-594",
            whatsnew_url=bad_url,
            pep_anchor="imghdr",
            pep_url="https://peps.python.org/pep-0594/#imghdr",
            summary_fact="Removed in 3.13.",
            verified_in_both=True,
        )
    with pytest.raises(ValidationError):
        CrossCheckNote(
            category="earlier_removal_excluded",
            module_name="smtpd",
            detail="Removed in 3.12.",
            source_url=bad_url,
        )
    with pytest.raises(ValidationError):
        SourceSnapshot(
            source_kind="pep_594",
            url=bad_url,
            fetched_utc="2026-12-29T00:00:00Z",
            content_sha256="a" * 64,
        )


@given(bad_line=st.integers(max_value=0))
def test_scan_finding_rejects_non_positive_line_numbers(bad_line: int) -> None:
    with pytest.raises(ValidationError):
        ScanFinding(
            file="app.py",
            line=bad_line,
            module="imghdr",
            statement="import imghdr",
            confidence="high",
            reason="Removed in Python 3.13.",
        )


def test_scan_finding_rejects_boolean_line_and_unknown_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ScanFinding.model_validate(
            {
                "file": "app.py",
                "line": True,
                "module": "imghdr",
                "statement": "import imghdr",
                "confidence": "high",
                "reason": "Removed in Python 3.13.",
            }
        )

    with pytest.raises(ValidationError):
        RemovalRecord.model_validate(
            {
                "module_name": "imghdr",
                "deprecated_in": "3.11",
                "removed_in": "3.13",
                "whatsnew_anchor": "pep-594",
                "whatsnew_url": "https://docs.python.org/3.13/whatsnew/3.13.html#pep-594",
                "pep_anchor": "imghdr",
                "pep_url": "https://peps.python.org/pep-0594/#imghdr",
                "summary_fact": "Removed in 3.13.",
                "verified_in_both": True,
                "unexpected_extra": "blocked",
            }
        )


@given(
    bad_mod=st.one_of(
        st.just(""),
        st.just("123mod"),
        st.just("imghdr; DROP TABLE removal_records"),
        st.just("../imghdr"),
        st.just("cgi.sub"),
        st.from_regex(r"[0-9][A-Za-z0-9_]{0,10}", fullmatch=True),
    )
)
def test_models_reject_invalid_module_identifiers(bad_mod: str) -> None:
    with pytest.raises(ValidationError):
        RemovalRecord(
            module_name=bad_mod,
            deprecated_in="3.11",
            removed_in="3.13",
            whatsnew_anchor="pep-594",
            whatsnew_url="https://docs.python.org/3.13/whatsnew/3.13.html#pep-594",
            pep_anchor="imghdr",
            pep_url="https://peps.python.org/pep-0594/#imghdr",
            summary_fact="Removed in 3.13.",
            verified_in_both=True,
        )


def test_models_are_frozen_and_parser_rejects_unsafe_base_urls() -> None:
    rec = RemovalRecord(
        module_name="imghdr",
        deprecated_in="3.11",
        removed_in="3.13",
        whatsnew_anchor="pep-594",
        whatsnew_url="https://docs.python.org/3.13/whatsnew/3.13.html#pep-594",
        pep_anchor="imghdr",
        pep_url="https://peps.python.org/pep-0594/#imghdr",
        summary_fact="Removed in 3.13.",
        verified_in_both=True,
    )
    with pytest.raises(ValidationError):
        rec.module_name = "cgi"  # type: ignore[misc]

    wn_html = (FIXTURES / "whatsnew_313_fixture.html").read_text(encoding="utf-8")
    pep_html = (FIXTURES / "pep594_fixture.html").read_text(encoding="utf-8")
    with pytest.raises(ParseError):
        build_crosschecked_catalog(
            wn_html,
            pep_html,
            whatsnew_base_url="javascript:alert(1)",
        )
