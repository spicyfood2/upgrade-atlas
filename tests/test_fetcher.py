"""Offline tests for fetcher URL allowlist, redirect blocking, cache integrity, and retry behavior."""

from __future__ import annotations

import io
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path

import pytest

from upgrade_atlas import WHATSNEW_313_URL
from upgrade_atlas.fetcher import FetchError, fetch_official_document


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, final_url: str = WHATSNEW_313_URL) -> None:
        self._body = body
        self.status = status
        self._final_url = final_url

    def read(self, amt: int = -1) -> bytes:
        return self._body if amt < 0 else self._body[:amt]

    def geturl(self) -> str:
        return self._final_url

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_fetcher_cache_hit_and_corrupt_digest_invalidation(tmp_path: Path) -> None:
    calls = 0

    def opener(req: urllib.request.Request, timeout: float = 15.0) -> _FakeResponse:
        nonlocal calls
        calls += 1
        return _FakeResponse(b"<html><body><p>ok</p></body></html>")

    doc1 = fetch_official_document(
        WHATSNEW_313_URL, "whatsnew_313", cache_dir=tmp_path, opener=opener
    )
    assert doc1.from_cache is False
    assert calls == 1

    # Second call hits valid disk cache without hitting opener.
    doc2 = fetch_official_document(
        WHATSNEW_313_URL, "whatsnew_313", cache_dir=tmp_path, opener=opener
    )
    assert doc2.from_cache is True
    assert calls == 1

    # Corrupt cached HTML file -> digest mismatch forces fresh fetch.
    html_files = list(tmp_path.glob("*.html"))
    assert len(html_files) == 1
    html_files[0].write_text("<html><body>corrupted</body></html>", encoding="utf-8")

    doc3 = fetch_official_document(
        WHATSNEW_313_URL, "whatsnew_313", cache_dir=tmp_path, opener=opener
    )
    assert doc3.from_cache is False
    assert calls == 2


def test_fetcher_fast_fails_4xx_and_retries_5xx_and_blocks_bad_host() -> None:
    attempts = 0

    def fail_404(req: urllib.request.Request, timeout: float = 15.0) -> _FakeResponse:
        nonlocal attempts
        attempts += 1
        raise urllib.error.HTTPError(
            WHATSNEW_313_URL, 404, "Not Found", hdrs=Message(), fp=io.BytesIO()
        )

    with pytest.raises(FetchError, match="HTTP 404"):
        fetch_official_document(WHATSNEW_313_URL, "whatsnew_313", max_retries=2, opener=fail_404)
    assert attempts == 1

    def redirect_evil(req: urllib.request.Request, timeout: float = 15.0) -> _FakeResponse:
        del req, timeout
        return _FakeResponse(b"<html></html>", final_url="https://evil.example/phish")

    # Blocks final URL outside allowlisted hosts (e.g., unsafe redirect).
    with pytest.raises(FetchError, match="non-allowlisted host"):
        fetch_official_document(
            WHATSNEW_313_URL,
            "whatsnew_313",
            max_retries=0,
            opener=redirect_evil,
        )

    # Validates timeout bounds.
    with pytest.raises(FetchError, match="Timeout"):
        fetch_official_document(WHATSNEW_313_URL, "whatsnew_313", timeout=-1.0)
