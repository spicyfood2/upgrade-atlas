"""Isolated HTTP fetcher for official Python documentation sources.

Only allows the explicitly configured Python 3.13 release notes and PEP 594 URLs,
uses a descriptive User-Agent, sensible timeouts, bounded retries, and an optional
local disk cache so network I/O stays completely separated from HTML parsing.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from upgrade_atlas import PEP_594_URL, WHATSNEW_313_URL, __version__

ALLOWED_URLS: frozenset[str] = frozenset({WHATSNEW_313_URL, PEP_594_URL})
USER_AGENT = (
    f"UpgradeAtlas/{__version__} "
    "(targeted Python 3.13 PEP 594 migration checker; +https://github.com/spicyfood2/upgrade-atlas)"
)
DEFAULT_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_CACHE_TTL_SECONDS = 3600


class FetchError(RuntimeError):
    """Raised when an official source cannot be fetched safely."""


@dataclass(frozen=True)
class FetchedDocument:
    """Raw HTML document plus provenance metadata."""

    source_kind: str
    url: str
    fetched_utc: str
    content_sha256: str
    html: str
    from_cache: bool = False


def sha256_text(text: str) -> str:
    """Compute hex SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _cache_paths(cache_dir: Path, url: str) -> tuple[Path, Path]:
    key = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    return cache_dir / f"{key}.html", cache_dir / f"{key}.meta.json"


def _read_cache(
    cache_dir: Path,
    url: str,
    source_kind: str,
    ttl_seconds: int,
) -> FetchedDocument | None:
    html_path, meta_path = _cache_paths(cache_dir, url)
    if not html_path.is_file() or not meta_path.is_file():
        return None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        fetched_utc = str(meta["fetched_utc"])
        fetched_dt = datetime.fromisoformat(fetched_utc.replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - fetched_dt).total_seconds()
        if age > ttl_seconds:
            return None
        html = html_path.read_text(encoding="utf-8")
        digest = sha256_text(html)
        if not html.strip():
            return None
        return FetchedDocument(
            source_kind=source_kind,
            url=url,
            fetched_utc=fetched_utc,
            content_sha256=digest,
            html=html,
            from_cache=True,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None


def _write_cache(cache_dir: Path, doc: FetchedDocument) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    html_path, meta_path = _cache_paths(cache_dir, doc.url)
    html_path.write_text(doc.html, encoding="utf-8")
    meta = {
        "source_kind": doc.source_kind,
        "url": doc.url,
        "fetched_utc": doc.fetched_utc,
        "content_sha256": doc.content_sha256,
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def fetch_official_document(
    url: str,
    source_kind: str,
    *,
    cache_dir: Path | None = None,
    ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    use_cache: bool = True,
    opener: Callable[..., object] | None = None,
) -> FetchedDocument:
    """Fetch one allowlisted Python documentation URL with bounded retry and caching."""
    if url not in ALLOWED_URLS:
        raise FetchError(f"URL is outside the allowed official documentation list: {url}")

    if use_cache and cache_dir is not None:
        cached = _read_cache(cache_dir, url, source_kind, ttl_seconds)
        if cached is not None:
            return cached

    http_open = opener or urllib.request.urlopen
    last_error: Exception | None = None

    for attempt in range(max_retries + 1):
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml;q=0.9",
            },
        )
        try:
            with http_open(req, timeout=timeout) as response:  # type: ignore[operator]
                status = getattr(response, "status", 200)
                if status != 200:
                    raise FetchError(f"Unexpected HTTP status {status} for {url}")
                raw = response.read()
            html = raw.decode("utf-8", errors="replace")
            if not html.strip() or "<html" not in html.lower():
                raise FetchError(f"Response from {url} was empty or not valid HTML.")
            doc = FetchedDocument(
                source_kind=source_kind,
                url=url,
                fetched_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                content_sha256=sha256_text(html),
                html=html,
                from_cache=False,
            )
            if cache_dir is not None:
                _write_cache(cache_dir, doc)
            return doc
        except urllib.error.HTTPError as exc:
            last_error = exc
            # Do not retry client errors (e.g., 403/404) or evade blocks.
            if 400 <= exc.code < 500:
                raise FetchError(f"HTTP {exc.code} while fetching {url}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, FetchError) as exc:
            last_error = exc

        if attempt < max_retries:
            time.sleep(0.5 * (attempt + 1))

    raise FetchError(f"Failed to fetch {url} after {max_retries + 1} attempts: {last_error}")


def fetch_all_official_sources(
    *,
    cache_dir: Path | None = None,
    use_cache: bool = True,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[FetchedDocument, FetchedDocument]:
    """Fetch both Python 3.13 What's New and PEP 594 documents."""
    whatsnew = fetch_official_document(
        WHATSNEW_313_URL,
        "whatsnew_313",
        cache_dir=cache_dir,
        use_cache=use_cache,
        timeout=timeout,
    )
    pep594 = fetch_official_document(
        PEP_594_URL,
        "pep_594",
        cache_dir=cache_dir,
        use_cache=use_cache,
        timeout=timeout,
    )
    return whatsnew, pep594
