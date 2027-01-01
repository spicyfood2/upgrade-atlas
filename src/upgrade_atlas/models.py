"""Frozen Pydantic v2 boundary models for Upgrade Atlas."""

from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlparse

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictInt, StringConstraints

MODULE_NAME_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]*$"
SHA256_HEX_PATTERN = r"^[0-9a-fA-F]{64}$"


def _validate_https_url(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Expected an absolute https:// URL with host, got {value!r}.")
    return value


def _validate_iso_utc(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Expected an ISO-8601 UTC timestamp, got {value!r}.") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone offset or 'Z', got {value!r}.")
    return value


NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
ModuleNameStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=MODULE_NAME_PATTERN),
]
HttpsUrlStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1),
    AfterValidator(_validate_https_url),
]
Sha256HexStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=SHA256_HEX_PATTERN),
]
IsoUtcStr = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1),
    AfterValidator(_validate_iso_utc),
]
SourceKind = Literal["whatsnew_313", "pep_594", "reviewed_seed"]
ConfidenceLevel = Literal["high", "medium"]

_FROZEN_STRICT_CONFIG = ConfigDict(frozen=True, extra="forbid")


class RemovalRecord(BaseModel):
    """Normalized, cross-checked PEP 594 removal record for Python 3.13."""

    model_config = _FROZEN_STRICT_CONFIG

    module_name: ModuleNameStr
    deprecated_in: NonEmptyStr
    removed_in: NonEmptyStr
    whatsnew_anchor: NonEmptyStr
    whatsnew_url: HttpsUrlStr
    pep_anchor: NonEmptyStr
    pep_url: HttpsUrlStr
    summary_fact: NonEmptyStr
    verified_in_both: bool


class CrossCheckNote(BaseModel):
    """Explicit discrepancy or scope exclusion discovered during cross-checking."""

    model_config = _FROZEN_STRICT_CONFIG

    category: NonEmptyStr
    module_name: ModuleNameStr
    detail: NonEmptyStr
    source_url: HttpsUrlStr


class SourceSnapshot(BaseModel):
    """Provenance metadata for one stored official documentation snapshot."""

    model_config = _FROZEN_STRICT_CONFIG

    source_kind: SourceKind
    url: HttpsUrlStr
    fetched_utc: IsoUtcStr
    content_sha256: Sha256HexStr


class ScanFinding(BaseModel):
    """Validated scan finding accepted at the SQLite persistence boundary."""

    model_config = _FROZEN_STRICT_CONFIG

    file: NonEmptyStr
    line: Annotated[StrictInt, Field(ge=1)]
    module: ModuleNameStr
    statement: str
    confidence: ConfidenceLevel
    reason: NonEmptyStr
    affected_release: NonEmptyStr | None = None
    whatsnew_url: HttpsUrlStr | None = None
    pep_url: HttpsUrlStr | None = None
    shadowed_by: str | None = None


class SeedSourceMeta(BaseModel):
    """One upstream source entry inside the reviewed offline seed JSON."""

    model_config = _FROZEN_STRICT_CONFIG

    url: HttpsUrlStr
    fetched_utc: IsoUtcStr
    content_sha256: Sha256HexStr


class SeedSources(BaseModel):
    """Required upstream source pair inside the reviewed offline seed JSON."""

    model_config = _FROZEN_STRICT_CONFIG

    whatsnew_313: SeedSourceMeta
    pep_594: SeedSourceMeta


class SeedPayload(BaseModel):
    """Top-level schema for `pep594_seed.json`."""

    model_config = _FROZEN_STRICT_CONFIG

    schema_version: Annotated[StrictInt, Field(ge=1)]
    generated_from: NonEmptyStr
    sources: SeedSources
    records: Annotated[tuple[RemovalRecord, ...], Field(min_length=1)]
    notes: tuple[CrossCheckNote, ...] = ()
