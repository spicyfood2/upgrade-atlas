"""Read-only local FastAPI inspection service for the Upgrade Atlas SQLite catalog."""

import base64
import binascii
import os
import sqlite3
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Path as PathParam, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from upgrade_atlas import TARGET_RELEASE, __version__
from upgrade_atlas.db import (
    connect_db,
    escape_like,
    get_crosscheck_notes,
    get_latest_snapshots,
    get_removal_map,
    init_db,
    load_reviewed_seed,
)

DEFAULT_API_DB_PATH = Path(".atlas_cache") / "catalog.sqlite3"
DEFAULT_PAGE_LIMIT = 10
MAX_PAGE_LIMIT = 100
MAX_QUERY_LENGTH = 128
MAX_CURSOR_LENGTH = 512
MODULE_NAME_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]*$"

_FROZEN_STRICT = ConfigDict(frozen=True, extra="forbid")


class ErrorDetail(BaseModel):
    """Consistent machine-readable error detail without stack traces or local paths."""

    model_config = _FROZEN_STRICT

    code: str
    message: str


class ErrorEnvelope(BaseModel):
    """Top-level error response envelope shared across all endpoints."""

    model_config = _FROZEN_STRICT

    error: ErrorDetail


class HealthResponse(BaseModel):
    """Health and catalog summary returned by `GET /api/v1/health`."""

    model_config = _FROZEN_STRICT

    status: Literal["ok"]
    version: str
    target_release: str
    catalog_size: int = Field(ge=0)
    snapshots_count: int = Field(ge=0)


class RemovalItem(BaseModel):
    """Public API representation of one Python 3.13 PEP 594 removal record."""

    model_config = _FROZEN_STRICT

    module_name: str
    deprecated_in: str
    removed_in: str
    whatsnew_anchor: str
    whatsnew_url: str
    pep_anchor: str
    pep_url: str
    summary_fact: str
    verified_in_both: bool


class CrossCheckNoteItem(BaseModel):
    """Public API representation of a catalog cross-check note."""

    model_config = _FROZEN_STRICT

    category: str
    module_name: str
    detail: str
    source_url: str


class PageInfo(BaseModel):
    """Opaque keyset cursor pagination metadata."""

    model_config = _FROZEN_STRICT

    limit: int = Field(ge=1, le=MAX_PAGE_LIMIT)
    has_more: bool
    next_cursor: str | None


class RemovalPageResponse(BaseModel):
    """Paginated list of Python 3.13 PEP 594 removal records."""

    model_config = _FROZEN_STRICT

    target_release: str
    query: str | None
    items: list[RemovalItem]
    pagination: PageInfo


class RemovalDetailResponse(BaseModel):
    """Detailed record for one removed module plus related cross-check notes."""

    model_config = _FROZEN_STRICT

    item: RemovalItem
    crosscheck_notes: list[CrossCheckNoteItem]


class _CursorPayload(BaseModel):
    model_config = _FROZEN_STRICT

    v: Literal[1]
    after: Annotated[str, StringConstraints(pattern=MODULE_NAME_PATTERN)]
    q: str


class _ApiError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _encode_cursor(after_module: str, normalized_query: str) -> str:
    payload = _CursorPayload(v=1, after=after_module, q=normalized_query)
    raw = payload.model_dump_json().encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_cursor(token: str, expected_query: str) -> str:
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        payload = _CursorPayload.model_validate_json(raw.decode("utf-8"))
    except (UnicodeError, binascii.Error, ValidationError) as exc:
        raise _ApiError(
            status_code=400,
            code="INVALID_CURSOR",
            message="The pagination cursor is malformed or unsupported.",
        ) from exc

    if payload.q != expected_query:
        raise _ApiError(
            status_code=400,
            code="INVALID_CURSOR",
            message="The pagination cursor does not match the active search query.",
        )
    return payload.after


def _ensure_seeded_db(db_path: Path) -> None:
    conn = connect_db(db_path)
    try:
        init_db(conn)
        if not get_removal_map(conn, target_release=TARGET_RELEASE):
            load_reviewed_seed(conn)
    finally:
        conn.close()


def _row_to_removal_item(row: sqlite3.Row) -> RemovalItem:
    return RemovalItem(
        module_name=str(row["module_name"]),
        deprecated_in=str(row["deprecated_in"]),
        removed_in=str(row["removed_in"]),
        whatsnew_anchor=str(row["whatsnew_anchor"]),
        whatsnew_url=str(row["whatsnew_url"]),
        pep_anchor=str(row["pep_anchor"]),
        pep_url=str(row["pep_url"]),
        summary_fact=str(row["summary_fact"]),
        verified_in_both=bool(row["verified_in_both"]),
    )


def _error_response(status_code: int, code: str, message: str) -> JSONResponse:
    envelope = ErrorEnvelope(error=ErrorDetail(code=code, message=message))
    return JSONResponse(status_code=status_code, content=envelope.model_dump())


def create_app(db_path: Path | str | None = None) -> FastAPI:
    """Create a read-only FastAPI application backed by the Upgrade Atlas SQLite catalog."""
    resolved_db = Path(
        db_path
        if db_path is not None
        else os.environ.get("ATLAS_DB_PATH", str(DEFAULT_API_DB_PATH))
    )
    _ensure_seeded_db(resolved_db)

    app = FastAPI(
        title="Upgrade Atlas API",
        version=__version__,
        description=(
            "Read-only local inspection API for the Python 3.12 -> 3.13 PEP 594 "
            "standard-library removal catalog."
        ),
    )

    @app.middleware("http")
    async def _add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'",
            )
        return response

    @app.exception_handler(_ApiError)
    async def _handle_api_error(_request: Request, exc: _ApiError) -> JSONResponse:
        return _error_response(exc.status_code, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        first_err = exc.errors()[0] if exc.errors() else None
        if first_err is not None:
            loc = ".".join(str(part) for part in first_err.get("loc", ()))
            msg = str(first_err.get("msg", "Invalid request parameter."))
            summary = f"{loc}: {msg}" if loc else msg
        else:
            summary = "Invalid request parameters."
        return _error_response(422, "VALIDATION_ERROR", summary)

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_request: Request, _exc: Exception) -> JSONResponse:
        return _error_response(500, "INTERNAL_ERROR", "An internal catalog error occurred.")

    @app.get(
        "/api/v1/health",
        response_model=HealthResponse,
        responses={500: {"model": ErrorEnvelope, "description": "Internal catalog error."}},
        summary="Check API and catalog health",
        tags=["catalog"],
    )
    def get_health() -> HealthResponse:
        conn = connect_db(resolved_db)
        try:
            catalog = get_removal_map(conn, target_release=TARGET_RELEASE)
            snapshots = get_latest_snapshots(conn)
            return HealthResponse(
                status="ok",
                version=__version__,
                target_release=TARGET_RELEASE,
                catalog_size=len(catalog),
                snapshots_count=len(snapshots),
            )
        finally:
            conn.close()

    @app.get(
        "/api/v1/removals",
        response_model=RemovalPageResponse,
        responses={
            400: {
                "model": ErrorEnvelope,
                "description": "Invalid or mismatched pagination cursor.",
            },
            422: {"model": ErrorEnvelope, "description": "Validation error."},
            500: {"model": ErrorEnvelope, "description": "Internal catalog error."},
        },
        summary="List Python 3.13 PEP 594 removed modules with keyset cursor pagination",
        tags=["catalog"],
    )
    def list_removals(
        limit: Annotated[
            int,
            Query(ge=1, le=MAX_PAGE_LIMIT, description="Maximum records to return per page."),
        ] = DEFAULT_PAGE_LIMIT,
        cursor: Annotated[
            str | None,
            Query(
                max_length=MAX_CURSOR_LENGTH,
                description="Opaque keyset cursor returned by the previous page.",
            ),
        ] = None,
        q: Annotated[
            str | None,
            Query(
                max_length=MAX_QUERY_LENGTH,
                description="Optional case-insensitive substring filter on module or summary.",
            ),
        ] = None,
    ) -> RemovalPageResponse:
        normalized_q = q.strip() if q is not None else ""
        after_module = _decode_cursor(cursor, normalized_q) if cursor is not None else None

        clauses = ["removed_in = ?"]
        params: list[object] = [TARGET_RELEASE]

        if after_module is not None:
            clauses.append("module_name > ?")
            params.append(after_module)

        if normalized_q:
            pattern = f"%{escape_like(normalized_q)}%"
            clauses.append(
                "(LOWER(module_name) LIKE LOWER(?) ESCAPE '\\' "
                "OR LOWER(summary_fact) LIKE LOWER(?) ESCAPE '\\')"
            )
            params.extend([pattern, pattern])

        sql = (
            "SELECT module_name, deprecated_in, removed_in, "
            "whatsnew_anchor, whatsnew_url, pep_anchor, pep_url, "
            "summary_fact, verified_in_both "
            "FROM removal_records "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY module_name ASC "
            "LIMIT ?"
        )
        params.append(limit + 1)

        conn = connect_db(resolved_db)
        try:
            rows = conn.execute(sql, tuple(params)).fetchall()
        finally:
            conn.close()

        has_more = len(rows) > limit
        page_rows = rows[:limit]
        items = [_row_to_removal_item(row) for row in page_rows]
        next_cursor = (
            _encode_cursor(items[-1].module_name, normalized_q) if has_more and items else None
        )

        return RemovalPageResponse(
            target_release=TARGET_RELEASE,
            query=normalized_q or None,
            items=items,
            pagination=PageInfo(limit=limit, has_more=has_more, next_cursor=next_cursor),
        )

    @app.get(
        "/api/v1/removals/{module_name}",
        response_model=RemovalDetailResponse,
        responses={
            404: {"model": ErrorEnvelope, "description": "Removed module not found."},
            422: {"model": ErrorEnvelope, "description": "Validation error."},
            500: {"model": ErrorEnvelope, "description": "Internal catalog error."},
        },
        summary="Fetch a single PEP 594 removal record by module name",
        tags=["catalog"],
    )
    def get_removal(
        module_name: Annotated[
            str,
            PathParam(
                min_length=1,
                max_length=64,
                pattern=MODULE_NAME_PATTERN,
                description="Python standard-library module identifier.",
            ),
        ],
    ) -> RemovalDetailResponse:
        conn = connect_db(resolved_db)
        try:
            row = conn.execute(
                """
                SELECT module_name, deprecated_in, removed_in,
                       whatsnew_anchor, whatsnew_url, pep_anchor, pep_url,
                       summary_fact, verified_in_both
                FROM removal_records
                WHERE removed_in = ? AND module_name = ?
                """,
                (TARGET_RELEASE, module_name),
            ).fetchone()
            if row is None:
                raise _ApiError(
                    status_code=404,
                    code="MODULE_NOT_FOUND",
                    message="No Python 3.13 PEP 594 removal record found for the requested module.",
                )

            all_notes = get_crosscheck_notes(conn)
            related_notes = [
                CrossCheckNoteItem(
                    category=note.category,
                    module_name=note.module_name,
                    detail=note.detail,
                    source_url=note.source_url,
                )
                for note in all_notes
                if note.module_name == module_name or note.module_name == f"_{module_name}"
            ]
            return RemovalDetailResponse(
                item=_row_to_removal_item(row),
                crosscheck_notes=related_notes,
            )
        finally:
            conn.close()

    return app
