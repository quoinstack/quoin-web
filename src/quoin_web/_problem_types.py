"""Internal types, constants and status/policy helpers for RFC 9457 problems."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from http import HTTPStatus
from types import MappingProxyType
from typing import Any, Protocol

PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_CONTENT_TYPE = PROBLEM_MEDIA_TYPE
DEFAULT_PROBLEM_TYPE = "about:blank"

DEFAULT_STATUS_CODES: Mapping[int, str] = MappingProxyType(
    {
        400: "bad_request",
        401: "unauthorized",
        403: "forbidden",
        404: "not_found",
        405: "method_not_allowed",
        409: "conflict",
        413: "payload_too_large",
        415: "unsupported_media_type",
        422: "validation_error",
        429: "rate_limited",
        500: "internal_error",
        502: "bad_gateway",
        503: "service_unavailable",
        504: "gateway_timeout",
    }
)

_RESERVED_KEYS = frozenset(
    {"type", "title", "status", "detail", "instance", "code", "request_id", "errors"}
)
DEFAULT_LOCATION_PREFIXES = frozenset({"body", "query", "path", "header", "cookie"})

#: Built-in Pydantic/FastAPI validation codes whose messages are static and do
#: not interpolate submitted input. Parsing/coercion errors that can include
#: input details (``uuid_parsing``, ``union_tag_invalid``, ``*_parsing``,
#: ``json_invalid``, ``url_parsing``/``url_syntax_violation``) are deliberately
#: excluded, as are custom-validator codes (``value_error``,
#: ``assertion_error``, ``PydanticCustomError`` types, ...). Any code outside
#: this strict allowlist uses ``default_detail``.
SAFE_VALIDATION_ERROR_CODES: frozenset[str] = frozenset(
    {
        "bool_type",
        "bytes_too_long",
        "bytes_too_short",
        "bytes_type",
        "callable_type",
        "date_type",
        "datetime_type",
        "decimal_max_digits",
        "decimal_max_places",
        "decimal_type",
        "decimal_whole_digits",
        "dict_type",
        "enum",
        "extra_forbidden",
        "finite_number",
        "float_too_big",
        "float_too_small",
        "float_type",
        "frozen_field",
        "frozen_instance",
        "frozenset_type",
        "greater_than",
        "greater_than_equal",
        "int_from_float",
        "int_too_big",
        "int_too_small",
        "int_type",
        "int_unsigned",
        "iterable_type",
        "json_type",
        "less_than",
        "less_than_equal",
        "list_too_long",
        "list_too_short",
        "list_type",
        "literal_error",
        "missing",
        "model_attributes_type",
        "model_type",
        "multiple_of",
        "pattern_mismatch",
        "set_type",
        "string_ascii",
        "string_pattern_mismatch",
        "string_too_long",
        "string_too_short",
        "string_type",
        "string_unicode",
        "time_delta_type",
        "time_type",
        "tuple_type",
        "tuple_variable_length",
        "union_tag_not_found",
        "unexpected_keyword_argument",
        "url_scheme",
        "url_too_long",
        "url_type",
        "uuid_type",
        "uuid_version",
    }
)
_HEADER_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_DEFAULT_IDENTIFIER_FIELD_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def validate_header_name(name: str) -> str:
    """Validate an RFC 9110 token header name; return it unchanged."""
    if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
        raise ValueError(f"invalid HTTP header name: {name!r}")
    return name


def validate_header_value(value: str) -> str:
    """Reject CR/LF, other control characters and out-of-latin-1 values."""
    if not isinstance(value, str):
        raise ValueError(f"invalid HTTP header value: {value!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in value):
        raise ValueError(f"invalid HTTP header value: {value!r}")
    if any(ord(ch) > 0xFF for ch in value):
        raise ValueError(f"invalid HTTP header value: {value!r}")
    return value


class _Unset:
    pass


_UNSET = _Unset()


@dataclass(frozen=True, slots=True)
class ErrorSpec:
    """One catalog entry describing an application error code."""

    status: int | None
    title: str
    description: str


@dataclass(frozen=True, slots=True)
class FieldError:
    """One field-level error inside the envelope's ``errors`` array."""

    field: str
    code: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"field": self.field, "code": self.code, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class LocationPolicy:
    """How validation locations become dotted request field paths.

    ``detail_transform`` receives ``(detail, error_type)`` and can replace the
    default safe handling. By default only static allowlisted messages pass
    through credential redaction; non-allowlisted/custom-validator messages use
    ``default_detail``.

    For ``extra_forbidden`` errors the final location segment is the submitted
    extra key, so it is replaced with ``extra_field_placeholder`` by default.
    Non-identifier string segments (for example arbitrary map keys such as
    ``planted-tag-key``) are replaced with ``unknown_key_placeholder``;
    identifier-like schema field names and numeric list indexes are preserved.
    Hosts needing a full schema allowlist (including identifier-like map keys
    or hyphenated field aliases) can configure ``identifier_field_pattern`` or
    ``field_transform``, which receives ``(field_path, error_type)`` after the
    default safe handling.
    """

    prefixes: frozenset[str] = DEFAULT_LOCATION_PREFIXES
    fallback_field: str = "body"
    default_code: str = "invalid"
    default_detail: str = "Invalid value"
    strip_value_error_prefix: bool = False
    detail_transform: Callable[[str, str], str] | None = None
    extra_field_placeholder: str = "<extra>"
    unknown_key_placeholder: str = "<key>"
    identifier_field_pattern: re.Pattern[str] = _DEFAULT_IDENTIFIER_FIELD_PATTERN
    field_transform: Callable[[str, str], str] | None = None

    def field_for(self, location: Sequence[object], *, error_code: str | None = None) -> str:
        raw_parts = list(location)
        if raw_parts and str(raw_parts[0]) in self.prefixes:
            raw_parts = raw_parts[1:]
        parts: list[str] = []
        for part in raw_parts:
            text = str(part)
            if isinstance(part, int) and not isinstance(part, bool):
                parts.append(text)
            elif self.identifier_field_pattern.fullmatch(text) is not None:
                parts.append(text)
            else:
                parts.append(self.unknown_key_placeholder)
        if error_code == "extra_forbidden" and parts:
            parts[-1] = self.extra_field_placeholder
        return ".".join(part for part in parts if part) or self.fallback_field


@dataclass(frozen=True, slots=True)
class ProblemPolicy:
    """Injectable policy hooks for the RFC 9457 envelope helpers."""

    type_uri: Callable[[str], str] | None = None
    title_overrides: Mapping[int, str] = field(default_factory=dict)
    code_overrides: Mapping[int, str] = field(default_factory=dict)
    default_code: Callable[[int], str] | None = None
    path_redactor: Callable[[str], str] | None = None
    request_id_provider: Callable[[], str | None] | None = None


DEFAULT_POLICY = ProblemPolicy()


@dataclass(frozen=True, slots=True)
class ProblemResponse:
    """A serialized problem response ready for raw-ASGI middleware."""

    status: int
    body: bytes
    headers: tuple[tuple[bytes, bytes], ...]


def status_title(status: int, *, policy: ProblemPolicy | None = None) -> str:
    """Human-readable title for an HTTP status, honouring policy overrides."""
    active = DEFAULT_POLICY if policy is None else policy
    override = active.title_overrides.get(status)
    if override is not None:
        return override
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "Error"


def status_code(status: int, *, policy: ProblemPolicy | None = None) -> str:
    """Stable machine code for an HTTP status, honouring policy overrides."""
    active = DEFAULT_POLICY if policy is None else policy
    override = active.code_overrides.get(status)
    if override is not None:
        return override
    known = DEFAULT_STATUS_CODES.get(status)
    if known is not None:
        return known
    if active.default_code is not None:
        return active.default_code(status)
    return "http_error" if status < 500 else "internal_error"


title_for_status = status_title
error_code_for_status = status_code


class ValidationLike(Protocol):
    """Anything exposing pydantic-style ``errors()``."""

    def errors(self) -> Iterable[Mapping[str, Any]]: ...
