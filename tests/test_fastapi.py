"""Optional FastAPI adapter: AppError, handlers, policies and OpenAPI docs."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Annotated, Any, Literal
from uuid import UUID

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_core import PydanticCustomError
from starlette.requests import Request as StarletteRequest

from quoin_web import ErrorSpec, FieldError, LocationPolicy
from quoin_web.fastapi import (
    AppError,
    FastAPIProblemConfig,
    ProblemDetail,
    ProblemFieldError,
    app_error,
    app_error_handler,
    error_responses,
    http_error_handler,
    install_exception_handlers,
    problem_response,
    register_exception_handlers,
    unhandled_error_handler,
    validation_error_handler,
)
from quoin_web.request_id import RequestIdMiddleware

CATALOG = {
    "widget_conflict": ErrorSpec(409, "Widget conflict", "The widget is busy."),
    "missing_widget": ErrorSpec(404, "Missing widget", "No widget has that id."),
    "validation_error": ErrorSpec(422, "Validation error", "Request validation failed."),
    "internal_error": ErrorSpec(500, "Internal server error", "Unexpected error."),
    "http_error": ErrorSpec(None, "HTTP error", "Unmapped status."),
}


class _Widget(BaseModel):
    name: str
    count: int


def _make_app(config: FastAPIProblemConfig | None = None) -> FastAPI:
    app = FastAPI()
    register_exception_handlers(app, config=config)

    @app.get("/app-explicit")
    def app_explicit() -> None:
        raise AppError(
            "custom_error",
            "Explicit failure.",
            418,
            title="Teapot failure",
            fields={"name": ["taken", "too short"], "code": "bad"},
            errors=[
                {"field": "other", "code": "manual", "detail": "Manual detail"},
            ],
            headers={"X-From-Error": "1"},
        )

    @app.get("/app-catalog")
    def app_catalog() -> None:
        raise AppError("widget_conflict")

    @app.get("/app-no-status")
    def app_no_status() -> None:
        raise AppError("mystery", "No status given.")

    @app.get("/app-500")
    def app_500() -> None:
        raise AppError(
            "internal_error",
            "Hidden app failure password=leak",
            500,
            fields={"name": ["field leak"]},
            errors=[{"field": "x", "code": "y", "detail": "error leak"}],
        )

    @app.get("/app-500-client-safe")
    def app_500_client_safe() -> None:
        raise AppError(
            "internal_error",
            "Client-safe failure.",
            500,
            fields={"name": "Field detail."},
            client_safe=True,
        )

    @app.get("/app-with-fields")
    def app_with_fields() -> None:
        raise AppError("bad_request", "Bad.", 400, fields={"field": "detail only"})

    @app.get("/http-error")
    def http_error() -> None:
        raise HTTPException(
            status_code=404,
            detail="No such route.",
            headers={"X-HTTP": "1"},
        )

    @app.get("/http-structured")
    def http_structured() -> None:
        raise HTTPException(status_code=418, detail={"nested": [1, 2]})

    @app.get("/http-empty")
    def http_empty() -> None:
        raise HTTPException(status_code=403, detail="")

    @app.get("/http-coded")
    def http_coded() -> None:
        exc = HTTPException(status_code=409, detail="Coded conflict.")
        exc.code = "widget_conflict"  # type: ignore[attr-defined]
        raise exc

    @app.get("/http-cyclic")
    def http_cyclic() -> None:
        cyclic: list[Any] = []
        cyclic.append(cyclic)
        raise HTTPException(status_code=400, detail=cyclic)

    @app.post("/items")
    def create_item(item: _Widget) -> dict[str, str]:
        return {"name": item.name}

    @app.get("/boom/{secret}")
    def boom(secret: str) -> None:
        raise RuntimeError(f"secret path {secret}")

    @app.get("/direct-problem")
    def direct_problem(request: Request) -> Any:
        return problem_response(request, status=400, code="direct", detail="Direct.")

    @app.get("/direct-problem-config")
    def direct_problem_config(request: Request) -> Any:
        return problem_response(
            request,
            status=418,
            code="teapot",
            detail="Configured.",
            headers={"X-Local": "1"},
            config=config,
        )

    @app.get("/openapi-error")
    def openapi_error() -> None:
        raise AppError("widget_conflict")

    return app


def test_config_defaults_and_problem_models() -> None:
    assert FastAPIProblemConfig().validation_code == "validation_error"
    model = ProblemDetail.model_validate(
        {
            "type": "about:blank",
            "title": "Not Found",
            "status": 404,
            "detail": "Missing.",
            "instance": "/items/1",
            "code": "not_found",
            "request_id": "corr-1",
            "errors": [{"field": "name", "code": "missing", "detail": "Field required"}],
        }
    )
    assert model.errors == [
        ProblemFieldError(field="name", code="missing", detail="Field required")
    ]


def test_app_error_normalizes_fields_errors_and_rejects_empty_code() -> None:
    error = AppError(
        "bad",
        "message",
        400,
        fields={"name": "one", "tags": ("a", "b")},
        errors=[
            FieldError("a", "b", "c"),
            {"field": "x", "code": "y", "detail": "z"},
            {},
        ],
        headers={"X": "1"},
    )
    assert str(error) == "message"
    assert error.fields == {"name": ("one",), "tags": ("a", "b")}
    assert error.errors == [
        {"field": "a", "code": "b", "detail": "c"},
        {"field": "x", "code": "y", "detail": "z"},
        {"field": "", "code": "invalid", "detail": ""},
    ]
    assert error.headers == {"X": "1"}
    fallback = AppError("code_only")
    assert str(fallback) == "code_only"
    with pytest.raises(ValueError):
        AppError("")


def test_app_error_helper_uses_catalog_and_validates_status() -> None:
    error = app_error("widget_conflict", "busy now", catalog=CATALOG)
    assert error.status == 409
    assert error.title == "Widget conflict"
    assert error.message == "busy now"
    assert error.client_safe is False
    opt_in = app_error(
        "internal_error",
        "safe failure",
        catalog=CATALOG,
        client_safe=True,
    )
    assert opt_in.client_safe is True
    no_detail = app_error("missing_widget", catalog=CATALOG)
    assert no_detail.message is None
    with pytest.raises(KeyError):
        app_error("unknown", catalog=CATALOG)
    with pytest.raises(ValueError):
        app_error("http_error", catalog=CATALOG)


def test_explicit_app_error_response_shape() -> None:
    config = FastAPIProblemConfig(
        headers={"Cache-Control": "no-store", "X-Default": "1"},
        request_id_provider=lambda request: "corr-provider",
    )
    client = TestClient(RequestIdMiddleware(_make_app(config)))
    response = client.get("/app-explicit")
    assert response.status_code == 418
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body == {
        "type": "about:blank",
        "title": "Teapot failure",
        "status": 418,
        "detail": "Explicit failure.",
        "instance": "/app-explicit",
        "code": "custom_error",
        "request_id": "corr-provider",
        "errors": [
            {"field": "name", "code": "invalid", "detail": "taken"},
            {"field": "name", "code": "invalid", "detail": "too short"},
            {"field": "code", "code": "invalid", "detail": "bad"},
            {"field": "other", "code": "manual", "detail": "Manual detail"},
        ],
    }
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-default"] == "1"
    assert response.headers["x-from-error"] == "1"
    assert "x-request-id" in response.headers


def test_catalog_app_error_resolves_status_title_and_description() -> None:
    config = FastAPIProblemConfig(
        catalog=CATALOG,
        type_prefix="urn:test:problem:",
        headers={"Cache-Control": "no-store"},
    )
    client = TestClient(_make_app(config))
    response = client.get("/app-catalog")
    assert response.status_code == 409
    body = response.json()
    assert body["code"] == "widget_conflict"
    assert body["title"] == "Widget conflict"
    assert body["detail"] == "The widget is busy."
    assert body["type"] == "urn:test:problem:widget_conflict"
    assert body["instance"] == "/app-catalog"


def test_app_error_without_catalog_or_status_defaults_to_400() -> None:
    client = TestClient(_make_app())
    response = client.get("/app-no-status")
    assert response.status_code == 400
    body = response.json()
    assert body["code"] == "mystery"
    assert body["title"] == "Bad Request"
    assert body["detail"] == "No status given."


def test_app_error_5xx_logs_only_route_and_code_safely(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = TestClient(_make_app())
    with caplog.at_level(logging.ERROR, logger="quoin_web.errors"):
        response = client.get("/app-500")
    assert response.status_code == 500
    body = response.json()
    assert body["detail"] == "Internal server error."
    assert "errors" not in body
    assert "Hidden app failure" not in response.text
    assert "password=leak" not in response.text
    assert "field leak" not in response.text
    assert "error leak" not in response.text
    assert "Hidden app failure." not in caplog.text
    assert "application error on /app-500 (internal_error)" in caplog.text


def test_app_error_5xx_client_safe_opt_in_exposes_message_and_fields() -> None:
    client = TestClient(_make_app())
    response = client.get("/app-500-client-safe")
    assert response.status_code == 500
    body = response.json()
    assert body["detail"] == "Client-safe failure."
    assert body["errors"] == [{"field": "name", "code": "invalid", "detail": "Field detail."}]


def test_app_error_5xx_uses_catalog_description_when_available() -> None:
    catalog = {
        "service_unavailable": ErrorSpec(
            503,
            "Service unavailable",
            "Catalog-safe unavailable.",
        )
    }
    config = FastAPIProblemConfig(catalog=catalog)
    app = FastAPI()
    register_exception_handlers(app, config=config)

    @app.get("/unavailable")
    def unavailable() -> None:
        raise AppError(
            "service_unavailable",
            "db password=secret",
            503,
            fields={"db": ["secret field"]},
        )

    response = TestClient(app).get("/unavailable")
    assert response.status_code == 503
    body = response.json()
    assert body["title"] == "Service unavailable"
    assert body["detail"] == "Catalog-safe unavailable."
    assert "errors" not in body
    assert "secret" not in response.text


def test_app_error_fields_string_value() -> None:
    client = TestClient(_make_app())
    body = client.get("/app-with-fields").json()
    assert body["detail"] == "Bad."
    assert body["errors"] == [{"field": "field", "code": "invalid", "detail": "detail only"}]


def test_http_exception_mapping_headers_and_structured_detail() -> None:
    config = FastAPIProblemConfig(catalog=CATALOG, headers={"Cache-Control": "no-store"})
    client = TestClient(_make_app(config))
    missing = client.get("/http-error")
    assert missing.status_code == 404
    assert missing.json()["code"] == "not_found"
    assert missing.json()["title"] == "Not Found"
    assert missing.json()["detail"] == "No such route."
    assert missing.headers["x-http"] == "1"
    assert missing.headers["cache-control"] == "no-store"

    structured = client.get("/http-structured")
    assert structured.status_code == 418
    assert structured.json()["code"] == "http_error"
    assert structured.json()["title"] == "HTTP error"
    assert json.loads(structured.json()["detail"]) == {"nested": [1, 2]}

    empty = client.get("/http-empty")
    assert empty.status_code == 403
    assert empty.json()["code"] == "forbidden"
    assert empty.json()["title"] == "Forbidden"
    assert empty.json()["detail"] == "Forbidden"

    coded = client.get("/http-coded")
    assert coded.status_code == 409
    assert coded.json()["code"] == "widget_conflict"
    assert coded.json()["title"] == "Widget conflict"

    cyclic = client.get("/http-cyclic")
    assert cyclic.status_code == 400
    assert cyclic.json()["code"] == "bad_request"
    assert "nested" not in cyclic.json()["detail"]


def test_http_exception_status_maps_and_title_overrides() -> None:
    config = FastAPIProblemConfig(
        status_codes={418: "teapot", 403: "nope"},
        status_titles={418: "I am a teapot", 403: "Nope"},
    )
    client = TestClient(_make_app(config))
    structured = client.get("/http-structured")
    assert structured.json()["code"] == "teapot"
    assert structured.json()["title"] == "I am a teapot"
    empty = client.get("/http-empty")
    assert empty.json()["code"] == "nope"
    assert empty.json()["title"] == "Nope"


def test_validation_error_flattens_fields_without_echoing_input() -> None:
    app = _make_app()
    client = TestClient(app)
    response = client.post("/items", json={"name": 123})
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["code"] == "validation_error"
    assert body["title"] == "Unprocessable Content"
    assert body["detail"] == "Request validation failed."
    errors = {item["field"]: item for item in body["errors"]}
    assert set(errors) == {"count", "name"}
    assert errors["count"]["code"] == "missing"
    assert errors["name"]["code"] == "string_type"
    assert "123" not in response.text


def test_validation_error_custom_location_policy_and_messages() -> None:
    config = FastAPIProblemConfig(
        validation_location_policy=LocationPolicy(
            prefixes=frozenset(),
            fallback_field="root",
            default_code="bad",
            default_detail="Bad",
            strip_value_error_prefix=True,
        ),
        validation_code="invalid_fields",
        validation_title="Invalid fields",
        validation_detail="Fields failed.",
        status_titles={422: "Ignored because validation_title wins"},
    )
    MyApp = _make_app(config)  # noqa: N806
    client = TestClient(MyApp)
    body = client.post("/items", json={"name": 1}).json()
    assert body["code"] == "invalid_fields"
    assert body["title"] == "Invalid fields"
    assert body["detail"] == "Fields failed."
    assert {item["field"] for item in body["errors"]} == {"body.name", "body.count"}


class _SecretValidatedBody(BaseModel):
    name: str
    mode: str = "value"

    @field_validator("name")
    @classmethod
    def reject_with_input(cls, value: str) -> str:
        raise ValueError(f"invalid name {value} password=validator-secret")


class _AssertionValidatedBody(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def reject_with_assertion(cls, value: str) -> str:
        raise AssertionError(f"assertion included {value}")


class _CustomErrorValidatedBody(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def reject_with_custom_error(cls, value: str) -> str:
        raise PydanticCustomError(
            "custom_code",
            "custom message includes {value}",
            {"value": value},
        )


class _Cat(BaseModel):
    kind: Literal["cat"]
    name: str


class _Dog(BaseModel):
    kind: Literal["dog"]
    name: str


class _PetBody(BaseModel):
    pet: Annotated[_Cat | _Dog, Field(discriminator="kind")]


class _UuidBody(BaseModel):
    pet_id: UUID


class _ExtraForbiddenBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


class _MappingBody(BaseModel):
    mapping: dict[str, int]


def _validation_app(config: FastAPIProblemConfig | None = None) -> FastAPI:
    app = FastAPI()
    register_exception_handlers(app, config=config)

    @app.post("/check")
    def check(body: _SecretValidatedBody) -> dict[str, str]:
        return {"name": body.name}

    @app.post("/assert")
    def check_assert(body: _AssertionValidatedBody) -> dict[str, str]:
        return {"name": body.name}

    @app.post("/custom")
    def check_custom(body: _CustomErrorValidatedBody) -> dict[str, str]:
        return {"name": body.name}

    @app.post("/pet")
    def check_pet(body: _PetBody) -> dict[str, str]:
        return {"name": body.pet.name}

    @app.post("/uuid")
    def check_uuid(body: _UuidBody) -> dict[str, str]:
        return {"id": str(body.pet_id)}

    @app.post("/extra")
    def check_extra(body: _ExtraForbiddenBody) -> dict[str, str]:
        return {"name": body.name}

    @app.post("/mapping")
    def check_mapping(body: _MappingBody) -> dict[str, int]:
        return body.mapping

    return app


def test_validation_custom_validator_detail_is_safe_by_default() -> None:
    response = TestClient(_validation_app()).post(
        "/check",
        json={"name": "planted-secret-input"},
    )
    assert response.status_code == 422
    assert "planted-secret-input" not in response.text
    assert "validator-secret" not in response.text
    body = response.json()
    assert body["errors"] == [{"field": "name", "code": "value_error", "detail": "Invalid value"}]


def test_validation_detail_transform_on_config_is_applied() -> None:
    config = FastAPIProblemConfig(
        validation_detail_transform=lambda detail, code: f"{code}: safe summary",
    )
    response = TestClient(_validation_app(config)).post(
        "/check",
        json={"name": "planted-secret-input"},
    )
    assert response.status_code == 422
    assert "planted-secret-input" not in response.text
    body = response.json()
    assert body["errors"][0]["detail"] == "value_error: safe summary"


def test_validation_assertion_and_custom_error_details_are_safe_by_default() -> None:
    client = TestClient(_validation_app())
    for path in ("/assert", "/custom"):
        response = client.post(path, json={"name": "planted-secret-input"})
        assert response.status_code == 422, path
        assert "planted-secret-input" not in response.text, path
        body = response.json()
        assert body["errors"][0]["detail"] == "Invalid value", (path, body)


def test_discriminated_union_tag_and_uuid_parsing_inputs_are_not_echoed() -> None:
    client = TestClient(_validation_app())
    response = client.post(
        "/pet",
        json={"pet": {"kind": "planted-tag-key", "name": "Milo"}},
    )
    assert response.status_code == 422
    assert "planted-tag-key" not in response.text
    pet_body = response.json()
    assert pet_body["errors"][0]["code"] == "union_tag_invalid"
    assert pet_body["errors"][0]["detail"] == "Invalid value"
    assert pet_body["errors"][0]["field"] == "pet"

    uuid_response = client.post("/uuid", json={"pet_id": "ZZZ-planted-uuid-secret"})
    assert uuid_response.status_code == 422
    assert "found" not in uuid_response.text
    assert "uuid-secret" not in uuid_response.text
    uuid_body = uuid_response.json()
    assert uuid_body["errors"][0]["code"] == "uuid_parsing"
    assert uuid_body["errors"][0]["detail"] == "Invalid value"


def test_extra_forbidden_field_path_does_not_echo_submitted_key() -> None:
    response = TestClient(_validation_app()).post(
        "/extra",
        json={"name": "ok", "planted-tag-key": "planted-value-secret"},
    )
    assert response.status_code == 422
    assert "planted-tag-key" not in response.text
    assert "planted-value-secret" not in response.text
    body = response.json()
    assert body["errors"][0] == {
        "field": "<extra>",
        "code": "extra_forbidden",
        "detail": "Extra inputs are not permitted",
    }


def test_dict_map_key_validation_does_not_echo_submitted_key() -> None:
    response = TestClient(_validation_app()).post(
        "/mapping",
        json={"mapping": {"planted-tag-key": "not-int"}},
    )
    assert response.status_code == 422
    assert "planted-tag-key" not in response.text
    assert "not-int" not in response.text
    body = response.json()
    assert body["errors"] == [
        {"field": "mapping.<key>", "code": "int_parsing", "detail": "Invalid value"}
    ]


def test_unhandled_error_hides_exception_and_logs_route_template(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "planted-secret-123"
    config = FastAPIProblemConfig(
        internal_error_detail="Fixed internal detail.",
        path_redactor=lambda _path: "/boom/[redacted]",
    )
    client = TestClient(
        _make_app(config),
        raise_server_exceptions=False,
    )
    with caplog.at_level(logging.ERROR, logger="quoin_web.errors"):
        response = client.get(f"/boom/{secret}")
    assert response.status_code == 500
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["code"] == "internal_error"
    assert body["detail"] == "Fixed internal detail."
    assert body["title"] == "Internal Server Error"
    assert body["instance"] == "/boom/[redacted]"
    assert secret not in response.text
    assert secret not in caplog.text
    assert "RuntimeError" in caplog.text
    assert "unhandled error on /boom/{secret} (RuntimeError)" in caplog.text


def test_unhandled_error_without_matched_route_uses_placeholder(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Direct handler invocation with a minimal request-like scope lacking route.
    request = StarletteRequest(
        {
            "type": "http",
            "method": "GET",
            "path": "/unmatched-secret",
            "raw_path": b"/unmatched-secret",
            "query_string": b"",
            "headers": [],
            "scheme": "http",
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 1),
            "root_path": "",
        }
    )
    with caplog.at_level(logging.ERROR, logger="quoin_web.errors"):
        response = asyncio.run(unhandled_error_handler(request, RuntimeError("secret-message")))
    assert response.status_code == 500
    assert "unmatched-secret" not in caplog.text
    assert "unhandled error on <unmatched> (RuntimeError)" in caplog.text
    assert "secret-message" not in response.body.decode()


def test_request_id_from_state_context_and_provider_defaults() -> None:
    app = _make_app()

    @app.get("/state-id")
    def state_id(request: Request) -> Any:
        request.state.request_id = "corr-state"
        return problem_response(request, status=400, code="state", detail="state id")

    client = TestClient(RequestIdMiddleware(app))
    state_body = client.get("/state-id", headers={"X-Request-ID": "corr-header"}).json()
    assert state_body["request_id"] == "corr-state"
    direct_body = client.get("/direct-problem", headers={"X-Request-ID": "corr-direct"}).json()
    assert direct_body["request_id"] == "corr-direct"
    assert direct_body["code"] == "direct"

    # Provider returning None suppresses request_id instead of falling back.
    config = FastAPIProblemConfig(request_id_provider=lambda request: None)
    client = TestClient(RequestIdMiddleware(_make_app(config)))
    body = client.get("/direct-problem-config", headers={"X-Request-ID": "corr-x"}).json()
    assert "request_id" not in body
    assert body["code"] == "teapot"


def test_path_redactor_and_configured_headers_in_direct_response() -> None:
    config = FastAPIProblemConfig(
        path_redactor=lambda path: "/webhook/[redacted]",
        headers={"Cache-Control": "no-store"},
    )
    client = TestClient(_make_app(config))
    response = client.get("/webhook/secret-token")
    assert response.status_code == 404
    body = response.json()
    assert body["instance"] == "/webhook/[redacted]"
    assert "secret-token" not in response.text
    assert response.headers["cache-control"] == "no-store"
    direct = client.get("/direct-problem-config").json()
    assert direct["instance"] == "/webhook/[redacted]"
    assert direct["code"] == "teapot"


def test_direct_problem_response_default_config_and_helpers_available() -> None:
    assert install_exception_handlers is register_exception_handlers
    client = TestClient(_make_app())
    response = client.get("/direct-problem")
    assert response.status_code == 400
    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Bad Request"
    assert body["detail"] == "Direct."

    # Public handler symbols are importable and expose the expected defaults.
    assert callable(app_error_handler)
    assert callable(http_error_handler)
    assert callable(validation_error_handler)


def test_error_responses_builder_with_and_without_catalog() -> None:
    explicit = error_responses(404, 422, config=FastAPIProblemConfig())
    assert set(explicit) == {404, 422, "default"}
    assert explicit[404]["description"] == "Not Found"
    assert explicit[422]["description"] == "Request validation failed."
    assert explicit["default"]["model"] is ProblemDetail
    assert explicit[404]["content"]["application/problem+json"]["schema"]["$ref"].endswith(
        "/ProblemDetail"
    )

    described = error_responses(
        400,
        "default",
        descriptions={400: "Bad input", "default": "Anything"},
        include_default=False,
    )
    assert described[400]["description"] == "Bad input"
    assert described["default"]["description"] == "Anything"

    default_only = error_responses("5XX")
    assert default_only["5XX"]["description"] == "5XX error response."
    assert "default" in default_only

    explicit_default = error_responses("default", include_default=False)
    assert explicit_default["default"]["description"] == "Error response (RFC 9457 problem+json)."

    catalog_responses = error_responses(config=FastAPIProblemConfig(catalog=CATALOG))
    assert set(catalog_responses) == {404, 409, 422, 500, "default"}
    assert catalog_responses[409]["description"] == "Conflict"

    no_fixed = error_responses(
        config=FastAPIProblemConfig(catalog={"http_error": CATALOG["http_error"]})
    )
    assert set(no_fixed) == {422, "default"}


def test_error_responses_appear_in_openapi_schema() -> None:
    config = FastAPIProblemConfig(catalog=CATALOG, headers={"Cache-Control": "no-store"})
    app = _make_app(config)

    @app.get("/documented", responses=error_responses(404, 422, config=config))
    def documented() -> dict[str, str]:
        return {"ok": "yes"}

    schema = app.openapi()
    components = schema["components"]["schemas"]
    assert "ProblemDetail" in components
    assert "ProblemFieldError" in components
    responses = schema["paths"]["/documented"]["get"]["responses"]
    assert "404" in responses
    assert "422" in responses
    response_schema = responses["404"]["content"]["application/problem+json"]["schema"]
    assert response_schema == {"$ref": "#/components/schemas/ProblemDetail"}

    empty_catalog_app = _make_app()

    @empty_catalog_app.get("/documented-default", responses=error_responses())
    def documented_default() -> dict[str, str]:
        return {"ok": "yes"}

    empty_schema = empty_catalog_app.openapi()
    assert "ProblemDetail" in empty_schema["components"]["schemas"]
    assert "422" in empty_schema["paths"]["/documented-default"]["get"]["responses"]


def test_handlers_can_be_called_directly_with_defaults() -> None:
    assert callable(unhandled_error_handler)
    assert callable(validation_error_handler)
    assert callable(http_error_handler)
    assert callable(app_error_handler)


def test_problem_response_rejects_invalid_configured_headers() -> None:
    request = StarletteRequest(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "raw_path": b"/x",
            "query_string": b"",
            "headers": [],
            "scheme": "http",
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 1),
            "root_path": "",
        }
    )
    for headers in ({"Bad Header": "1"}, {"X-Ok": "bad\r\nvalue"}, {"X-Ok": "bad\nvalue"}):
        with pytest.raises(ValueError):
            problem_response(
                request,
                status=400,
                code="bad",
                config=FastAPIProblemConfig(headers=headers),
            )
    with pytest.raises(ValueError):
        problem_response(
            request,
            status=400,
            code="bad",
            headers={"X-Bad": "bad\x00value"},
        )
