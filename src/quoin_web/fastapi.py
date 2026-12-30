"""Optional FastAPI adapter for the RFC 9457 problem envelope.

This module is imported only when the optional ``fastapi`` extra is installed.
It provides an application error type, exception-handler registration, a
response helper and an OpenAPI error-response builder. Nothing here hard-codes
application error codes: callers inject their own catalog, type prefix, status
maps, validation location policy and default headers through
:class:`FastAPIProblemConfig`.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from quoin_web.problems import (
    DEFAULT_PROBLEM_TYPE,
    PROBLEM_MEDIA_TYPE,
    ErrorSpec,
    FieldError,
    LocationPolicy,
    ProblemPolicy,
    flatten_field_errors,
    flatten_fields,
    problem_payload,
    validate_header_name,
    validate_header_value,
)
from quoin_web.problems import status_code as fallback_status_code
from quoin_web.problems import status_title as fallback_status_title
from quoin_web.request_id import current_request_id

DEFAULT_VALIDATION_CODE = "validation_error"
DEFAULT_VALIDATION_DETAIL = "Request validation failed."
DEFAULT_INTERNAL_ERROR_CODE = "internal_error"
DEFAULT_INTERNAL_ERROR_DETAIL = "Internal server error."
DEFAULT_UNHANDLED_LOGGER_NAME = "quoin_web.errors"


class ProblemFieldError(BaseModel):
    """One field-level error inside :class:`ProblemDetail`."""

    field: str
    code: str
    detail: str


class ProblemDetail(BaseModel):
    """Documented error envelope: RFC 9457 members plus ecosystem extensions."""

    type: str = DEFAULT_PROBLEM_TYPE
    title: str
    status: int
    detail: str | None = None
    instance: str | None = None
    code: str
    request_id: str | None = None
    errors: list[ProblemFieldError] | None = None


@dataclass(frozen=True, slots=True)
class FastAPIProblemConfig:
    """Injectable policy for the FastAPI adapter (no app catalogs built in)."""

    catalog: Mapping[str, ErrorSpec] | None = None
    type_prefix: str | None = None
    status_codes: Mapping[int, str] | None = None
    status_titles: Mapping[int, str] | None = None
    validation_location_policy: LocationPolicy | None = None
    headers: Mapping[str, str] | None = None
    path_redactor: Callable[[str], str] | None = None
    request_id_provider: Callable[[Request], str | None] | None = None
    validation_code: str = DEFAULT_VALIDATION_CODE
    validation_title: str | None = None
    validation_detail: str = DEFAULT_VALIDATION_DETAIL
    validation_detail_transform: Callable[[str, str], str] | None = None
    internal_error_code: str = DEFAULT_INTERNAL_ERROR_CODE
    internal_error_detail: str = DEFAULT_INTERNAL_ERROR_DETAIL
    unhandled_logger_name: str = DEFAULT_UNHANDLED_LOGGER_NAME


DEFAULT_CONFIG = FastAPIProblemConfig()


def _core_policy(config: FastAPIProblemConfig) -> ProblemPolicy:
    title_overrides = {} if config.status_titles is None else dict(config.status_titles)
    code_overrides = {} if config.status_codes is None else dict(config.status_codes)
    type_uri: Callable[[str], str] | None = None
    if config.type_prefix is not None:
        prefix = config.type_prefix

        def type_uri(code: str) -> str:
            return f"{prefix}{code}"

    return ProblemPolicy(
        type_uri=type_uri,
        title_overrides=title_overrides,
        code_overrides=code_overrides,
        path_redactor=config.path_redactor,
        request_id_provider=None,
    )


def _normalize_errors(
    errors: Sequence[FieldError | Mapping[str, Any]],
) -> list[dict[str, str]]:
    normalized: list[dict[str, str]] = []
    for error in errors:
        if isinstance(error, FieldError):
            normalized.append(error.to_dict())
        else:
            normalized.append(
                {
                    "field": str(error.get("field") or ""),
                    "code": str(error.get("code") or "invalid"),
                    "detail": str(error.get("detail") or ""),
                }
            )
    return normalized


class AppError(Exception):
    """An application error rendered as a canonical problem+json body.

    ``status`` may be left as ``None`` when a catalog entry supplied through
    :class:`FastAPIProblemConfig` resolves it; otherwise it defaults to 400 in
    the handler. Use :func:`app_error` to build catalog-backed errors whose
    status and title cannot drift.

    For statuses at or above 500 the handler ignores ``message`` and field
    errors by default and answers with the catalog description (or the
    configured safe internal detail); pass ``client_safe=True`` only for an
    explicitly client-safe 5xx message/field payload.
    """

    def __init__(
        self,
        code: str,
        message: str | None = None,
        status: int | None = None,
        *,
        title: str | None = None,
        fields: Mapping[str, Sequence[str]] | None = None,
        field_code: str = "invalid",
        errors: Sequence[FieldError | Mapping[str, Any]] | None = None,
        headers: Mapping[str, str] | None = None,
        client_safe: bool = False,
    ) -> None:
        if not code:
            raise ValueError("AppError code must be non-empty")
        super().__init__(code if message is None else message)
        self.code = code
        self.message = message
        self.status = status
        self.title = title
        self.client_safe = client_safe
        self.fields: dict[str, tuple[str, ...]] = {
            str(key): (value,) if isinstance(value, str) else tuple(value)
            for key, value in (fields or {}).items()
        }
        self.field_code = field_code
        self.errors = _normalize_errors(errors) if errors else []
        self.headers = dict(headers or {})


def app_error(
    code: str,
    detail: str | None = None,
    *,
    catalog: Mapping[str, ErrorSpec],
    headers: Mapping[str, str] | None = None,
    fields: Mapping[str, Sequence[str]] | None = None,
    field_code: str = "invalid",
    errors: Sequence[FieldError | Mapping[str, Any]] | None = None,
    client_safe: bool = False,
) -> AppError:
    """Build an :class:`AppError` from *catalog* so status/title cannot drift."""
    spec = catalog[code]
    if spec.status is None:
        raise ValueError(f"error code {code!r} has no fixed HTTP status")
    return AppError(
        code,
        detail,
        spec.status,
        title=spec.title,
        fields=fields,
        field_code=field_code,
        errors=errors,
        headers=headers,
        client_safe=client_safe,
    )


def _request_id(request: Request, config: FastAPIProblemConfig) -> str | None:
    provider = config.request_id_provider
    if provider is not None:
        resolved = provider(request)
        return resolved if isinstance(resolved, str) and resolved else None
    stamped = getattr(getattr(request, "state", None), "request_id", None)
    if isinstance(stamped, str) and stamped:
        return stamped
    return current_request_id()


def _merged_headers(
    config: FastAPIProblemConfig, headers: Mapping[str, str] | None
) -> dict[str, str]:
    merged = dict(config.headers or {})
    if headers:
        merged.update(headers)
    for name, value in merged.items():
        validate_header_name(name)
        validate_header_value(value)
    return merged


def problem_response(
    request: Request,
    *,
    status: int,
    code: str,
    detail: str | None = None,
    title: str | None = None,
    errors: Sequence[FieldError | Mapping[str, Any]] | None = None,
    headers: Mapping[str, str] | None = None,
    config: FastAPIProblemConfig | None = None,
) -> JSONResponse:
    """Build one canonical ``application/problem+json`` FastAPI response."""
    active = DEFAULT_CONFIG if config is None else config
    payload = problem_payload(
        status=status,
        detail=detail,
        code=code,
        title=title,
        instance=request.url.path,
        errors=errors,
        request_id=_request_id(request, active),
        policy=_core_policy(active),
    )
    return JSONResponse(
        status_code=status,
        content=payload,
        media_type=PROBLEM_MEDIA_TYPE,
        headers=_merged_headers(active, headers),
    )


async def app_error_handler(
    request: Request,
    exc: AppError,
    *,
    config: FastAPIProblemConfig | None = None,
) -> JSONResponse:
    """Render an :class:`AppError`, resolving catalog status/title when unset."""
    active = DEFAULT_CONFIG if config is None else config
    spec = None if active.catalog is None else active.catalog.get(exc.code)
    if exc.status is not None:
        status = exc.status
    elif spec is not None and spec.status is not None:
        status = spec.status
    else:
        status = 400
    policy = _core_policy(active)
    title = exc.title
    if title is None:
        title = spec.title if spec is not None else fallback_status_title(status, policy=policy)
    resolved_errors: list[dict[str, str]] = flatten_fields(exc.fields, code=exc.field_code)
    resolved_errors.extend(exc.errors)
    resolved_detail: str
    if status >= 500 and not exc.client_safe:
        resolved_detail = spec.description if spec is not None else active.internal_error_detail
        resolved_errors = []
    else:
        candidate_detail = exc.message
        if candidate_detail is None:
            candidate_detail = (
                spec.description
                if spec is not None
                else fallback_status_title(status, policy=policy)
            )
        resolved_detail = candidate_detail
    if status >= 500:
        logger = logging.getLogger(active.unhandled_logger_name)
        logger.error("application error on %s (%s)", _safe_route(request), exc.code)
    return problem_response(
        request,
        status=status,
        code=exc.code,
        detail=resolved_detail,
        title=title,
        errors=resolved_errors or None,
        headers=exc.headers,
        config=active,
    )


def _serialize_detail(detail: Any) -> str:
    if isinstance(detail, str):
        return detail
    try:
        return json.dumps(detail, ensure_ascii=False, default=str)
    except TypeError, ValueError:
        return str(detail)


async def http_error_handler(
    request: Request,
    exc: StarletteHTTPException,
    *,
    config: FastAPIProblemConfig | None = None,
) -> JSONResponse:
    """Render a framework ``HTTPException`` through the canonical envelope."""
    active = DEFAULT_CONFIG if config is None else config
    status = exc.status_code
    policy = _core_policy(active)
    candidate = getattr(exc, "code", None)
    if isinstance(candidate, str) and candidate:
        code = candidate
    else:
        code = fallback_status_code(status, policy=policy)
    spec = None if active.catalog is None else active.catalog.get(code)
    if spec is not None:
        title = spec.title
    else:
        title = fallback_status_title(status, policy=policy)
    detail = _serialize_detail(exc.detail) if exc.detail not in (None, "") else title
    return problem_response(
        request,
        status=status,
        code=code,
        detail=detail,
        title=title,
        headers=exc.headers,
        config=active,
    )


async def validation_error_handler(
    request: Request,
    exc: RequestValidationError,
    *,
    config: FastAPIProblemConfig | None = None,
) -> JSONResponse:
    """Render FastAPI validation failures as flattened canonical field errors."""
    active = DEFAULT_CONFIG if config is None else config
    policy = _core_policy(active)
    location_policy = active.validation_location_policy
    if active.validation_detail_transform is not None:
        base_policy = LocationPolicy() if location_policy is None else location_policy
        location_policy = replace(
            base_policy,
            detail_transform=active.validation_detail_transform,
        )
    errors = flatten_field_errors(exc.errors(), location_policy=location_policy)
    title = active.validation_title or fallback_status_title(422, policy=policy)
    return problem_response(
        request,
        status=422,
        code=active.validation_code,
        detail=active.validation_detail,
        title=title,
        errors=errors,
        config=active,
    )


def _safe_route(request: Request) -> str:
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    if isinstance(template, str) and template:
        return template
    return "<unmatched>"


async def unhandled_error_handler(
    request: Request,
    exc: Exception,
    *,
    config: FastAPIProblemConfig | None = None,
) -> JSONResponse:
    """Render a fixed 500 body; log only the route template and class name."""
    active = DEFAULT_CONFIG if config is None else config
    logger = logging.getLogger(active.unhandled_logger_name)
    logger.error("unhandled error on %s (%s)", _safe_route(request), type(exc).__name__)
    policy = _core_policy(active)
    return problem_response(
        request,
        status=500,
        code=active.internal_error_code,
        detail=active.internal_error_detail,
        title=fallback_status_title(500, policy=policy),
        config=active,
    )


def register_exception_handlers(
    app: FastAPI,
    *,
    config: FastAPIProblemConfig | None = None,
) -> None:
    """Install AppError, HTTPException, validation and 500 handlers on *app*."""
    active = DEFAULT_CONFIG if config is None else config

    async def _handle_app_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, AppError)
        return await app_error_handler(request, exc, config=active)

    async def _handle_http_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, StarletteHTTPException)
        return await http_error_handler(request, exc, config=active)

    async def _handle_validation_error(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, RequestValidationError)
        return await validation_error_handler(request, exc, config=active)

    async def _handle_unhandled_error(request: Request, exc: Exception) -> Response:
        return await unhandled_error_handler(request, exc, config=active)

    app.add_exception_handler(AppError, _handle_app_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(Exception, _handle_unhandled_error)


install_exception_handlers = register_exception_handlers


def _documented_response(description: str) -> dict[str, Any]:
    return {
        "model": ProblemDetail,
        "description": description,
        "content": {
            PROBLEM_MEDIA_TYPE: {
                "schema": {"$ref": "#/components/schemas/ProblemDetail"},
            },
        },
    }


def error_responses(
    *statuses: int | str,
    config: FastAPIProblemConfig | None = None,
    descriptions: Mapping[int | str, str] | None = None,
    include_default: bool = True,
) -> dict[int | str, dict[str, Any]]:
    """Build documented OpenAPI error responses for *statuses*.

    With no explicit statuses the builder derives them from the injected
    catalog's fixed statuses (falling back to 422), and adds a ``default``
    response when ``include_default`` is true. No application codes are
    hard-coded here.
    """
    active = DEFAULT_CONFIG if config is None else config
    policy = _core_policy(active)
    selected: list[int | str] = list(statuses)
    if not selected:
        if active.catalog:
            selected.extend(
                sorted({spec.status for spec in active.catalog.values() if spec.status is not None})
            )
        if not selected:
            selected.append(422)

    responses: dict[int | str, dict[str, Any]] = {}
    for status in selected:
        key: int | str = status
        if descriptions is not None and key in descriptions:
            description = descriptions[key]
        elif isinstance(status, int):
            if status == 422:
                description = active.validation_detail
            else:
                description = fallback_status_title(status, policy=policy)
        elif status == "default":
            description = "Error response (RFC 9457 problem+json)."
        else:
            description = f"{status} error response."
        responses[key] = _documented_response(description)
    if include_default and "default" not in responses:
        description = (
            descriptions["default"]
            if descriptions is not None and "default" in descriptions
            else "Error response (RFC 9457 problem+json)."
        )
        responses["default"] = _documented_response(description)
    return responses


__all__ = [
    "AppError",
    "FastAPIProblemConfig",
    "ProblemDetail",
    "ProblemFieldError",
    "app_error",
    "app_error_handler",
    "error_responses",
    "http_error_handler",
    "install_exception_handlers",
    "problem_response",
    "register_exception_handlers",
    "unhandled_error_handler",
    "validation_error_handler",
]
