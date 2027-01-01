"""Offline API contract tests, algebraic cursor pagination proofs, and schema parity."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from fastapi.testclient import TestClient
from hypothesis import given, settings, strategies as st
import pytest

from upgrade_atlas import TARGET_RELEASE
from upgrade_atlas.api import create_app
from upgrade_atlas.db import connect_db, get_removal_map, search_removals

REPO_ROOT = Path(__file__).resolve().parents[1]


def _build_client(tmp_path: Path) -> tuple[TestClient, Path]:
    db_path = tmp_path / "api_catalog.sqlite3"
    app = create_app(db_path=db_path)
    return TestClient(app, raise_server_exceptions=False), db_path


def _expected_modules(db_path: Path, query: str) -> list[str]:
    conn = connect_db(db_path)
    try:
        if query.strip():
            return [r.module_name for r in search_removals(conn, query)]
        return sorted(get_removal_map(conn, target_release=TARGET_RELEASE).keys())
    finally:
        conn.close()


def _traverse_all_pages(client: TestClient, *, limit: int, query: str = "") -> list[list[str]]:
    pages: list[list[str]] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()

    while True:
        params: dict[str, object] = {"limit": limit}
        if query:
            params["q"] = query
        if cursor is not None:
            params["cursor"] = cursor

        resp = client.get("/api/v1/removals", params=params)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        page_mods = [item["module_name"] for item in body["items"]]
        assert len(page_mods) <= limit
        pages.append(page_mods)

        page_info = body["pagination"]
        assert page_info["limit"] == limit
        if not page_info["has_more"]:
            assert page_info["next_cursor"] is None
            break

        next_cursor = page_info["next_cursor"]
        assert isinstance(next_cursor, str) and next_cursor
        assert next_cursor not in seen_cursors, "Pagination cursor repeated (non-terminating loop)."
        seen_cursors.add(next_cursor)
        cursor = next_cursor
        # Strict termination upper bound: cannot exceed 19 + 1 pages on the 19-module catalog.
        assert len(pages) <= 25

    return pages


def test_health_endpoint_reports_seeded_catalog(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    body = resp.json()
    assert body["status"] == "ok"
    assert body["target_release"] == TARGET_RELEASE
    assert body["catalog_size"] == 19
    assert body["snapshots_count"] == 2


def test_oversized_query_and_cursor_are_rejected_with_422(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)
    resp_q = client.get("/api/v1/removals", params={"q": "a" * 129})
    assert resp_q.status_code == 422
    assert resp_q.json()["error"]["code"] == "VALIDATION_ERROR"

    resp_cursor = client.get("/api/v1/removals", params={"cursor": "x" * 513})
    assert resp_cursor.status_code == 422
    assert resp_cursor.json()["error"]["code"] == "VALIDATION_ERROR"


@pytest.mark.parametrize("limit", list(range(1, 22)))
def test_cursor_pagination_exhaustive_partition_invariants(tmp_path: Path, limit: int) -> None:
    """Prove completeness, pairwise disjointness, order, and termination for every limit 1..21."""
    client, db_path = _build_client(tmp_path)
    expected = _expected_modules(db_path, "")
    assert len(expected) == 19

    pages = _traverse_all_pages(client, limit=limit)

    # Exact termination bound: ceil(|D| / limit)
    expected_page_count = (len(expected) + limit - 1) // limit
    assert len(pages) == expected_page_count

    # Pairwise disjointness: P_i ∩ P_j == ∅ for all i != j
    seen: set[str] = set()
    for page in pages:
        page_set = set(page)
        assert len(page_set) == len(page), "Duplicate element within a single page."
        assert seen.isdisjoint(page_set), "Overlap detected between distinct pages."
        seen.update(page_set)

    # Completeness + deterministic ordering: concat(P_k) == sorted(D)
    flattened = [mod for page in pages for mod in page]
    assert flattened == expected


@settings(max_examples=40, deadline=None)
@given(
    limit=st.integers(min_value=1, max_value=25),
    query=st.sampled_from(["", "a", "c", "i", "3.11", "audio", "uu", "nonexistent_xyz", "%", "_"]),
)
def test_cursor_pagination_property_invariants_with_filters(
    tmp_path_factory: pytest.TempPathFactory,
    limit: int,
    query: str,
) -> None:
    """Property-based proof across arbitrary page sizes and search filters."""
    db_dir = tmp_path_factory.mktemp("hyp_api")
    client, db_path = _build_client(db_dir)
    expected = _expected_modules(db_path, query)

    pages = _traverse_all_pages(client, limit=limit, query=query)
    flattened = [mod for page in pages for mod in page]

    assert flattened == expected
    assert len(set(flattened)) == len(flattened)
    if expected:
        assert len(pages) == (len(expected) + limit - 1) // limit
    else:
        assert pages == [[]]


def test_invalid_cursors_and_filter_mismatch_return_structured_400(tmp_path: Path) -> None:
    client, db_path = _build_client(tmp_path)

    # Obtain a valid cursor for unfiltered listing
    first_page = client.get("/api/v1/removals", params={"limit": 3})
    assert first_page.status_code == 200
    valid_cursor = first_page.json()["pagination"]["next_cursor"]
    assert isinstance(valid_cursor, str)

    bad_json_cursor = base64.urlsafe_b64encode(b'{"v": 99, "after": "cgi", "q": ""}').decode()
    extra_key_cursor = base64.urlsafe_b64encode(
        b'{"v": 1, "after": "cgi", "q": "", "evil": true}'
    ).decode()
    malformed_cases = [
        {"cursor": "!!!not-base64!!!"},
        {"cursor": base64.urlsafe_b64encode(b"not-json").decode()},
        {"cursor": bad_json_cursor},
        {"cursor": extra_key_cursor},
        # Reusing an unfiltered cursor with a different `q` filter breaks partition invariants
        {"cursor": valid_cursor, "q": "cgi"},
    ]

    for params in malformed_cases:
        resp = client.get("/api/v1/removals", params=params)
        assert resp.status_code == 400, f"Expected 400 for {params}, got {resp.status_code}"
        body = resp.json()
        assert body["error"]["code"] == "INVALID_CURSOR"
        assert isinstance(body["error"]["message"], str)
        assert str(db_path) not in resp.text
        assert "Traceback" not in resp.text


@pytest.mark.parametrize("bad_limit", [0, -5, 101, "abc"])
def test_out_of_range_limit_returns_structured_422_without_leaks(
    tmp_path: Path,
    bad_limit: object,
) -> None:
    client, db_path = _build_client(tmp_path)
    resp = client.get("/api/v1/removals", params={"limit": bad_limit})
    assert resp.status_code == 422
    body = resp.json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert isinstance(body["error"]["message"], str)
    assert str(db_path) not in resp.text
    assert "Traceback" not in resp.text


def test_single_module_lookup_and_404_error_contract(tmp_path: Path) -> None:
    client, db_path = _build_client(tmp_path)

    ok = client.get("/api/v1/removals/imghdr")
    assert ok.status_code == 200
    payload = ok.json()
    assert payload["item"]["module_name"] == "imghdr"
    assert payload["item"]["removed_in"] == "3.13"
    assert payload["item"]["pep_url"].startswith("https://peps.python.org/pep-0594/")

    missing = client.get("/api/v1/removals/not_a_removed_module")
    assert missing.status_code == 404
    err = missing.json()
    assert err["error"]["code"] == "MODULE_NOT_FOUND"
    assert str(db_path) not in missing.text
    assert "Traceback" not in missing.text


def test_internal_error_never_leaks_paths_or_tracebacks(tmp_path: Path) -> None:
    db_path = tmp_path / "broken_secret_dir" / "catalog.sqlite3"
    app = create_app(db_path=db_path)
    # Drop table after startup to force an internal SQLite error at request time.
    conn = connect_db(db_path)
    try:
        conn.execute("DROP TABLE removal_records")
        conn.commit()
    finally:
        conn.close()

    client = TestClient(app, raise_server_exceptions=False)
    resp = client.get("/api/v1/removals")
    assert resp.status_code == 500
    body = resp.json()
    assert body == {
        "error": {
            "code": "INTERNAL_ERROR",
            "message": "An internal catalog error occurred.",
        }
    }
    assert "broken_secret_dir" not in resp.text
    assert "removal_records" not in resp.text
    assert "Traceback" not in resp.text


def test_checked_in_openapi_matches_live_schema(tmp_path: Path) -> None:
    openapi_path = REPO_ROOT / "docs" / "openapi.json"
    assert openapi_path.is_file(), "docs/openapi.json must be checked in."
    checked_in = json.loads(openapi_path.read_text(encoding="utf-8"))

    app = create_app(db_path=tmp_path / "schema.sqlite3")
    live = app.openapi()

    assert str(live["openapi"]).startswith("3.1.")
    assert checked_in == live


def test_llms_txt_follows_specification() -> None:
    llms_path = REPO_ROOT / "docs" / "llms.txt"
    assert llms_path.is_file(), "docs/llms.txt must exist."
    content = llms_path.read_text(encoding="utf-8")
    lines = [line.rstrip() for line in content.splitlines()]
    assert lines[0].startswith("# ")
    blockquotes = [line for line in lines if line.startswith("> ")]
    assert len(blockquotes) == 1
    assert len(blockquotes[0]) <= 202
    assert any(line.startswith("## ") for line in lines)
    assert "https://github.com/spicyfood2/upgrade-atlas" in content
    assert "/api/v1/removals" in content
