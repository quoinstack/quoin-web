"""Internal RFC 9457 problem payload/serialization helpers."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from ._problem_types import (
    _RESERVED_KEYS,
    _UNSET,
    DEFAULT_POLICY,
    DEFAULT_PROBLEM_TYPE,
    PROBLEM_MEDIA_TYPE,
    FieldError,
    ProblemPolicy,
    ProblemResponse,
    _Unset,
    status_code,
    status_title,
    validate_header_name,
    validate_header_value,
)


def _context_request_id() -> str | None:
    from quoin_web.request_id import current_request_id

    return current_request_id()


def _normalize_errors(
    errors: Iterable[FieldError | Mapping[str, Any]],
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


def problem_payload(
    *,
    status: int,
    detail: str | None = None,
    code: str | None = None,
    title: str | None = None,
    instance: str | None = None,
    errors: Iterable[FieldError | Mapping[str, Any]] | None = None,
    request_id: str | None | _Unset = _UNSET,
    problem_type: str | None = None,
    extensions: Mapping[str, Any] | None = None,
    policy: ProblemPolicy | None = None,
) -> dict[str, Any]:
    """Build one RFC 9457 problem document with ecosystem extensions."""
    active = DEFAULT_POLICY if policy is None else policy
    resolved_code = code or status_code(status, policy=active)
    resolved_title = title or status_title(status, policy=active)
    if problem_type is not None:
        resolved_type = problem_type
    elif active.type_uri is not None:
        resolved_type = active.type_uri(resolved_code)
    else:
        resolved_type = DEFAULT_PROBLEM_TYPE
    payload: dict[str, Any] = {
        "type": resolved_type,
        "title": resolved_title,
        "status": status,
    }
    if detail is not None:
        payload["detail"] = detail
    if instance:
        redactor = active.path_redactor
        payload["instance"] = redactor(instance) if redactor is not None else instance
    payload["code"] = resolved_code
    if isinstance(request_id, _Unset):
        provider = active.request_id_provider
        resolved_request_id = provider() if provider is not None else _context_request_id()
    else:
        resolved_request_id = request_id
    if resolved_request_id:
        payload["request_id"] = resolved_request_id
    if errors is not None:
        normalized = _normalize_errors(errors)
        if normalized:
            payload["errors"] = normalized
    if extensions:
        for key, value in extensions.items():
            if key not in _RESERVED_KEYS:
                payload.setdefault(key, value)
    return payload


def _serialize(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def problem_bytes(
    *,
    status: int,
    detail: str | None = None,
    code: str | None = None,
    title: str | None = None,
    instance: str | None = None,
    errors: Iterable[FieldError | Mapping[str, Any]] | None = None,
    request_id: str | None | _Unset = _UNSET,
    problem_type: str | None = None,
    extensions: Mapping[str, Any] | None = None,
    policy: ProblemPolicy | None = None,
) -> bytes:
    """Serialize one problem document to UTF-8 JSON bytes."""
    return _serialize(
        problem_payload(
            status=status,
            detail=detail,
            code=code,
            title=title,
            instance=instance,
            errors=errors,
            request_id=request_id,
            problem_type=problem_type,
            extensions=extensions,
            policy=policy,
        )
    )


def problem_headers(
    body: bytes,
    *,
    content_type: str = PROBLEM_MEDIA_TYPE,
    extra: Mapping[str, str] | None = None,
) -> list[tuple[bytes, bytes]]:
    """Raw-ASGI headers for a pre-serialized problem body."""
    validate_header_value(content_type)
    if not content_type.isascii():
        raise ValueError(f"content_type must be ASCII: {content_type!r}")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", content_type.encode("ascii")),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    reserved = {b"content-type", b"content-length"}
    for name, value in (extra or {}).items():
        validate_header_name(name)
        validate_header_value(value)
        raw_name = name.lower().encode("latin-1")
        if raw_name in reserved:
            continue
        headers.append((raw_name, value.encode("latin-1")))
    return headers


def build_problem_response(
    *,
    status: int,
    detail: str | None = None,
    code: str | None = None,
    title: str | None = None,
    instance: str | None = None,
    errors: Iterable[FieldError | Mapping[str, Any]] | None = None,
    request_id: str | None | _Unset = _UNSET,
    problem_type: str | None = None,
    extensions: Mapping[str, Any] | None = None,
    headers: Mapping[str, str] | None = None,
    policy: ProblemPolicy | None = None,
) -> ProblemResponse:
    """Build a raw-ASGI-ready :class:`ProblemResponse`."""
    body = problem_bytes(
        status=status,
        detail=detail,
        code=code,
        title=title,
        instance=instance,
        errors=errors,
        request_id=request_id,
        problem_type=problem_type,
        extensions=extensions,
        policy=policy,
    )
    return ProblemResponse(
        status=status,
        body=body,
        headers=tuple(problem_headers(body, extra=headers)),
    )
