"""Internal validation field-error flattening for RFC 9457 problem envelopes."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from quoin_web.redaction import redact_text

from ._problem_types import (
    SAFE_VALIDATION_ERROR_CODES,
    LocationPolicy,
    ValidationLike,
)


def flatten_field_errors(
    errors: Iterable[Mapping[str, Any]],
    *,
    location_policy: LocationPolicy | None = None,
) -> list[dict[str, str]]:
    """Flatten pydantic-style error mappings into ``{field, code, detail}``."""
    policy = LocationPolicy() if location_policy is None else location_policy
    flattened: list[dict[str, str]] = []
    for error in errors:
        raw_location = error.get("loc")
        if isinstance(raw_location, (list, tuple)):
            location: Sequence[object] = raw_location
        elif raw_location is None:
            location = ()
        else:
            location = (raw_location,)
        raw_code = error.get("type")
        code = str(raw_code) if raw_code else policy.default_code
        field_path = policy.field_for(location, error_code=code)
        if policy.field_transform is not None:
            field_path = policy.field_transform(field_path, code) or policy.fallback_field
        raw_message = error.get("msg")
        detail = str(raw_message) if raw_message else policy.default_detail
        if policy.strip_value_error_prefix:
            detail = detail.removeprefix("Value error, ")
        transform = policy.detail_transform
        if transform is not None:
            detail = redact_text(transform(detail, code))
        elif code not in SAFE_VALIDATION_ERROR_CODES:
            detail = policy.default_detail
        else:
            detail = redact_text(detail)
        if not detail:
            detail = policy.default_detail
        flattened.append({"field": field_path, "code": code, "detail": detail})
    return flattened


field_errors = flatten_field_errors


def flatten_validation_error(
    exc: ValidationLike,
    *,
    location_policy: LocationPolicy | None = None,
) -> list[dict[str, str]]:
    """Flatten an exception exposing ``errors()`` (pydantic/FastAPI style)."""
    return flatten_field_errors(exc.errors(), location_policy=location_policy)


def flatten_fields(
    fields: Mapping[str, Sequence[str]],
    *,
    code: str = "invalid",
) -> list[dict[str, str]]:
    """Flatten a ``{field: [messages]}`` mapping into field-error entries."""
    flattened: list[dict[str, str]] = []
    for field_name, messages in fields.items():
        details: Sequence[str] = (messages,) if isinstance(messages, str) else messages
        for detail in details:
            flattened.append({"field": str(field_name), "code": code, "detail": str(detail)})
    return flattened


def validation_detail(
    errors: Sequence[Mapping[str, str]],
    *,
    fallback: str = "Request validation failed.",
) -> str:
    """Summary detail built from the first field error, or *fallback*."""
    if not errors:
        return fallback
    first = errors[0]
    field_name = str(first.get("field") or "")
    detail = str(first.get("detail") or "")
    return f"{field_name}: {detail}" if field_name else detail
