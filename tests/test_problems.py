"""RFC 9457 problem envelope core: payload, bytes, headers and policies."""

from __future__ import annotations

import json
from typing import Any

import pytest

from quoin_web.problems import (
    DEFAULT_LOCATION_PREFIXES,
    DEFAULT_POLICY,
    DEFAULT_PROBLEM_TYPE,
    DEFAULT_STATUS_CODES,
    PROBLEM_CONTENT_TYPE,
    PROBLEM_MEDIA_TYPE,
    ErrorSpec,
    FieldError,
    LocationPolicy,
    ProblemPolicy,
    ProblemResponse,
    build_problem_response,
    error_code_for_status,
    field_errors,
    flatten_field_errors,
    flatten_fields,
    flatten_validation_error,
    problem_bytes,
    problem_headers,
    problem_payload,
    status_code,
    status_title,
    title_for_status,
    validation_detail,
)
from quoin_web.request_id import request_id_var


@pytest.mark.parametrize(
    ("status", "title"),
    [
        (400, "Bad Request"),
        (404, "Not Found"),
        (422, "Unprocessable Content"),
        (503, "Service Unavailable"),
    ],
)
def test_status_title_defaults(status: int, title: str) -> None:
    assert status_title(status) == title
    assert title_for_status(status) == title


def test_status_title_unknown_and_overrides() -> None:
    assert status_title(499) == "Error"
    policy = ProblemPolicy(title_overrides={404: "Missing", 499: "Client closed request"})
    assert status_title(404, policy=policy) == "Missing"
    assert status_title(499, policy=policy) == "Client closed request"
    assert status_title(400, policy=policy) == "Bad Request"


def test_status_code_defaults_and_fallbacks() -> None:
    assert status_code(404) == "not_found"
    assert status_code(422) == "validation_error"
    assert error_code_for_status(404) == "not_found"
    assert status_code(418) == "http_error"
    assert status_code(599) == "internal_error"
    assert DEFAULT_STATUS_CODES[429] == "rate_limited"
    policy = ProblemPolicy(
        code_overrides={404: "missing", 418: "teapot"},
        default_code=lambda status: f"status_{status}",
    )
    assert status_code(404, policy=policy) == "missing"
    assert status_code(418, policy=policy) == "teapot"
    assert status_code(599, policy=policy) == "status_599"


def test_problem_payload_basic_shape_and_optional_members() -> None:
    payload = problem_payload(status=404, detail="No such widget.", instance="/api/widgets/1")
    assert payload == {
        "type": DEFAULT_PROBLEM_TYPE,
        "title": "Not Found",
        "status": 404,
        "detail": "No such widget.",
        "instance": "/api/widgets/1",
        "code": "not_found",
    }
    assert DEFAULT_PROBLEM_TYPE == "about:blank"
    assert PROBLEM_CONTENT_TYPE == PROBLEM_MEDIA_TYPE == "application/problem+json"

    minimal = problem_payload(status=400)
    assert "detail" not in minimal
    assert "instance" not in minimal
    assert minimal["title"] == "Bad Request"


def test_problem_payload_request_id_from_context_provider_and_explicit_none() -> None:
    token = request_id_var.set("corr-context")
    try:
        assert problem_payload(status=500)["request_id"] == "corr-context"
    finally:
        request_id_var.reset(token)
    provider = ProblemPolicy(request_id_provider=lambda: "corr-provider")
    payload = problem_payload(status=500, policy=provider)
    assert payload["request_id"] == "corr-provider"
    assert "request_id" not in problem_payload(status=500, request_id=None, policy=provider)
    assert (
        problem_payload(status=500, request_id="explicit", policy=provider)["request_id"]
        == "explicit"
    )


def test_problem_payload_policy_hooks_and_overrides() -> None:
    policy = ProblemPolicy(
        type_uri=lambda code: f"urn:example:problem:{code}",
        title_overrides={422: "Validation error"},
        code_overrides={422: "invalid_request"},
        path_redactor=lambda path: "/redacted" if "secret" in path else path,
        request_id_provider=lambda: "corr-policy",
    )
    payload = problem_payload(
        status=422,
        detail="bad",
        instance="/api/secret/token",
        errors=[
            FieldError("name", "missing", "Field required"),
            {"field": "age", "code": "int_parsing", "detail": "Not an int"},
            {"field": "", "code": "", "detail": ""},
        ],
        extensions={"trace": "t-1", "title": "ignored", "detail": "ignored"},
        policy=policy,
    )
    assert payload["type"] == "urn:example:problem:invalid_request"
    assert payload["title"] == "Validation error"
    assert payload["code"] == "invalid_request"
    assert payload["instance"] == "/redacted"
    assert payload["request_id"] == "corr-policy"
    assert payload["trace"] == "t-1"
    assert payload["title"] != "ignored"
    assert payload["detail"] == "bad"
    assert payload["errors"] == [
        {"field": "name", "code": "missing", "detail": "Field required"},
        {"field": "age", "code": "int_parsing", "detail": "Not an int"},
        {"field": "", "code": "invalid", "detail": ""},
    ]

    explicit = problem_payload(
        status=200,
        detail="ok",
        title="Fine",
        code="fine",
        problem_type="https://example.test/problem/fine",
        errors=[FieldError("x", "y", "z")],
        policy=policy,
    )
    assert explicit["type"] == "https://example.test/problem/fine"
    assert explicit["title"] == "Fine"
    assert explicit["code"] == "fine"

    # Empty error iterables are omitted rather than emitting "errors": [].
    assert "errors" not in problem_payload(status=400, errors=[], policy=policy)
    assert "instance" not in problem_payload(status=400, instance="")


def test_problem_bytes_headers_and_response_builder() -> None:
    body = problem_bytes(
        status=413,
        detail="Demasiado grande: ñ",
        instance="/webhook/secret-token",
        request_id="corr-bytes",
        code="payload_too_large",
    )
    decoded = json.loads(body.decode("utf-8"))
    assert decoded["detail"] == "Demasiado grande: ñ"
    assert decoded["instance"] == "/webhook/secret-token"
    assert decoded["request_id"] == "corr-bytes"

    headers = problem_headers(
        body,
        extra={
            "X-Custom": "1",
            "Content-Type": "ignored",
            "Content-Length": "0",
        },
    )
    assert headers == [
        (b"content-type", b"application/problem+json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"x-custom", b"1"),
    ]
    assert problem_headers(body, content_type="application/json")[0] == (
        b"content-type",
        b"application/json",
    )

    response = build_problem_response(
        status=422,
        detail="Request validation failed.",
        code="validation_error",
        instance="/api/items",
        errors=[{"field": "name", "code": "missing", "detail": "Field required"}],
        request_id="corr-resp",
        headers={"Cache-Control": "no-store"},
    )
    assert isinstance(response, ProblemResponse)
    assert response.status == 422
    assert response.body == problem_bytes(
        status=422,
        detail="Request validation failed.",
        code="validation_error",
        instance="/api/items",
        errors=[{"field": "name", "code": "missing", "detail": "Field required"}],
        request_id="corr-resp",
    )
    assert dict(response.headers) == {
        b"content-type": b"application/problem+json",
        b"content-length": str(len(response.body)).encode("ascii"),
        b"cache-control": b"no-store",
    }


def test_field_error_to_dict() -> None:
    error = FieldError("name", "missing", "Field required")
    assert error.to_dict() == {"field": "name", "code": "missing", "detail": "Field required"}


def test_location_policy_defaults_and_customization() -> None:
    assert DEFAULT_LOCATION_PREFIXES >= {"body", "query", "path", "header", "cookie"}
    policy = LocationPolicy()
    assert policy.field_for(("body", "items", 0, "name")) == "items.0.name"
    assert policy.field_for(("query", "limit")) == "limit"
    assert policy.field_for(()) == "body"
    assert policy.field_for(("body",)) == "body"
    assert policy.field_for(("metadata", "name")) == "metadata.name"

    custom = LocationPolicy(
        prefixes=frozenset({"payload"}),
        fallback_field="root",
        default_code="bad",
        default_detail="Bad value",
        strip_value_error_prefix=True,
    )
    assert custom.field_for(("payload", "field")) == "field"
    assert custom.field_for(("body", "field")) == "body.field"
    assert custom.field_for(("payload",)) == "root"
    assert policy.field_for(("body", "submitted-extra"), error_code="extra_forbidden") == "<extra>"
    assert (
        policy.field_for(
            ("body", "nested", "submitted-extra"),
            error_code="extra_forbidden",
        )
        == "nested.<extra>"
    )
    assert policy.field_for(("body", "mapping", "planted-tag-key")) == "mapping.<key>"
    assert policy.field_for(("body", "mapping", 0)) == "mapping.0"


def test_flatten_field_errors_handles_locations_defaults_and_prefix() -> None:
    errors: list[dict[str, Any]] = [
        {"loc": ("body", "name"), "type": "missing", "msg": "Field required"},
        {"loc": ["query", 2, "tag"], "type": "string_type", "msg": "Input should be a string"},
        {"loc": "custom", "type": None, "msg": None},
        {"loc": None},
        {"loc": ("body", "password"), "type": "value_error", "msg": "Value error, weak"},
        {"loc": ("body", "token"), "type": "string_type", "msg": "Invalid token=leak-me"},
    ]
    flattened = flatten_field_errors(errors)
    assert flattened == [
        {"field": "name", "code": "missing", "detail": "Field required"},
        {"field": "2.tag", "code": "string_type", "detail": "Input should be a string"},
        {"field": "custom", "code": "invalid", "detail": "Invalid value"},
        {"field": "body", "code": "invalid", "detail": "Invalid value"},
        {"field": "password", "code": "value_error", "detail": "Invalid value"},
        {"field": "token", "code": "string_type", "detail": "Invalid token=[REDACTED]"},
    ]
    assert field_errors(errors[0:1]) == flattened[0:1]
    # Custom validator messages can only be exposed through an explicit
    # transform; strip_value_error_prefix alone still chooses the safe detail.
    stripped = flatten_field_errors(
        errors[4:5],
        location_policy=LocationPolicy(
            strip_value_error_prefix=True,
            detail_transform=lambda detail, code: f"{code}: {detail}",
        ),
    )
    assert stripped[0]["detail"] == "value_error: weak"
    empty_transform = flatten_field_errors(
        errors[4:5],
        location_policy=LocationPolicy(detail_transform=lambda _detail, _code: ""),
    )
    assert empty_transform[0]["detail"] == "Invalid value"


def test_flatten_field_errors_default_safe_for_custom_validator_codes() -> None:
    flattened = flatten_field_errors(
        [
            {
                "loc": ("body", "name"),
                "type": "assertion_error",
                "msg": "Assertion failed, bad value planted-input",
            },
            {
                "loc": ("body", "name"),
                "type": "custom_code",
                "msg": "bad value planted-input",
            },
            {
                "loc": ("body", "count"),
                "type": "greater_than_equal",
                "msg": "Input should be greater than or equal to 1",
            },
            {
                "loc": ("body", "kind"),
                "type": "union_tag_invalid",
                "msg": "Input tag 'planted-tag-key' does not match 'a', 'b'",
            },
            {
                "loc": ("body", "id"),
                "type": "uuid_parsing",
                "msg": "Input should be a valid UUID, invalid character: found `Z` at 0",
            },
            {
                "loc": ("body", "n"),
                "type": "int_parsing",
                "msg": "Input should be a valid integer",
            },
        ]
    )
    assert flattened[0]["detail"] == "Invalid value"
    assert flattened[1]["detail"] == "Invalid value"
    assert flattened[2]["detail"] == "Input should be greater than or equal to 1"
    assert flattened[3]["detail"] == "Invalid value"
    assert flattened[4]["detail"] == "Invalid value"
    assert flattened[5]["detail"] == "Invalid value"


def test_extra_forbidden_field_paths_are_sanitized_and_transformable() -> None:
    errors = [
        {
            "loc": ("body", "planted-tag-key"),
            "type": "extra_forbidden",
            "msg": "Extra inputs are not permitted",
        },
        {
            "loc": ("body", "nested", "planted-nested-key"),
            "type": "extra_forbidden",
            "msg": "Extra inputs are not permitted",
        },
    ]
    flattened = flatten_field_errors(errors)
    assert flattened == [
        {
            "field": "<extra>",
            "code": "extra_forbidden",
            "detail": "Extra inputs are not permitted",
        },
        {
            "field": "nested.<extra>",
            "code": "extra_forbidden",
            "detail": "Extra inputs are not permitted",
        },
    ]
    assert "planted" not in repr(flattened)

    custom = flatten_field_errors(
        errors[0:1],
        location_policy=LocationPolicy(
            extra_field_placeholder="<unknown>",
            field_transform=lambda field, code: f"{code}:{field}",
        ),
    )
    assert custom[0]["field"] == "extra_forbidden:<unknown>"
    fallback = flatten_field_errors(
        errors[0:1],
        location_policy=LocationPolicy(field_transform=lambda _field, _code: ""),
    )
    assert fallback[0]["field"] == "body"


def test_dict_map_key_field_paths_are_sanitized_and_transformable() -> None:
    errors = [
        {
            "loc": ("body", "mapping", "planted-tag-key"),
            "type": "int_parsing",
            "msg": "Input should be a valid integer",
        },
        {
            "loc": ("body", "mapping", 0),
            "type": "int_parsing",
            "msg": "Input should be a valid integer",
        },
    ]
    flattened = flatten_field_errors(errors)
    assert flattened == [
        {"field": "mapping.<key>", "code": "int_parsing", "detail": "Invalid value"},
        {"field": "mapping.0", "code": "int_parsing", "detail": "Invalid value"},
    ]
    assert "planted-tag-key" not in repr(flattened)
    custom = flatten_field_errors(
        errors[0:1],
        location_policy=LocationPolicy(unknown_key_placeholder="<map-key>"),
    )
    assert custom[0]["field"] == "mapping.<map-key>"
    identifier_key = [
        {
            "loc": ("body", "mapping", "planted_key"),
            "type": "int_parsing",
            "msg": "Input should be a valid integer",
        }
    ]
    transformed = flatten_field_errors(
        identifier_key,
        location_policy=LocationPolicy(
            field_transform=lambda field, code: (
                "mapping.<key>" if field.startswith("mapping.") else field
            )
        ),
    )
    assert transformed[0]["field"] == "mapping.<key>"


def test_flatten_validation_error_accepts_errors_protocol() -> None:
    class _Validation:
        def errors(self) -> list[dict[str, Any]]:
            return [{"loc": ("body", "port"), "type": "greater_than_equal", "msg": "Too small"}]

    assert flatten_validation_error(_Validation()) == [
        {"field": "port", "code": "greater_than_equal", "detail": "Too small"}
    ]


def test_flatten_fields_accepts_strings_and_sequences() -> None:
    assert flatten_fields({"name": ["required", "too short"], "code": "bad code"}) == [
        {"field": "name", "code": "invalid", "detail": "required"},
        {"field": "name", "code": "invalid", "detail": "too short"},
        {"field": "code", "code": "invalid", "detail": "bad code"},
    ]
    assert flatten_fields({"name": ["taken"]}, code="conflict") == [
        {"field": "name", "code": "conflict", "detail": "taken"}
    ]


def test_validation_detail_uses_first_field_or_fallback() -> None:
    assert validation_detail([]) == "Request validation failed."
    assert validation_detail([], fallback="invalid request") == "invalid request"
    assert (
        validation_detail(
            [
                {"field": "password", "code": "missing", "detail": "Field required"},
                {"field": "name", "code": "missing", "detail": "Field required"},
            ]
        )
        == "password: Field required"
    )
    assert validation_detail([{"field": "", "code": "x", "detail": "Plain"}]) == "Plain"


def test_error_spec_and_default_policy() -> None:
    spec = ErrorSpec(409, "Conflict", "Already exists.")
    assert spec.status == 409
    assert DEFAULT_POLICY.type_uri is None


def test_header_validation_rejects_injection_and_invalid_names() -> None:
    body = b"{}"
    for name in ("", "Bad Header", "bad\r\nname", "colon:name", "non-ascii-\u00e4", "tab\tname"):
        with pytest.raises(ValueError):
            problem_headers(body, extra={name: "value"})
    for value in ("bad\r\nvalue", "bad\nvalue", "bad\rvalue", "null\x00", "tab\tvalue", "\x85"):
        with pytest.raises(ValueError):
            problem_headers(body, extra={"X-Custom": value})
    with pytest.raises(ValueError):
        problem_headers(body, extra={"X-Custom": "\u20ac"})
    with pytest.raises(ValueError):
        problem_headers(body, content_type="application/problem+json\r\nX: y")
    with pytest.raises(ValueError):
        problem_headers(body, content_type="application/problem+json-\u00e9")
    with pytest.raises(ValueError):
        problem_headers(body, extra={"X-Custom": 1})  # type: ignore[dict-item]
    with pytest.raises(ValueError):
        build_problem_response(status=400, detail="bad", headers={"X Bad": "1"})

    headers = problem_headers(
        body,
        extra={"X-Custom_1!": "value", "Content-Type": "ignored"},
    )
    assert (b"x-custom_1!", b"value") in headers
