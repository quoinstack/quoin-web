"""Request-id validation, raw-ASGI middleware and context/log correlation."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import uuid
from typing import Any

import pytest

from quoin_web.problems import ProblemResponse
from quoin_web.request_id import (
    MAX_REQUEST_ID_LENGTH,
    ASGIApp,
    ASGIMessage,
    ASGIReceive,
    ASGIScope,
    ASGISend,
    RequestIdFilter,
    RequestIdMiddleware,
    bounded_request_id,
    current_request_id,
    normalize_request_id,
    request_id_var,
    valid_request_id,
)


def _scope(
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    scope_type: str = "http",
    path: str = "/",
    state: Any = None,
) -> ASGIScope:
    scope: ASGIScope = {
        "type": scope_type,
        "method": "GET",
        "path": path,
        "headers": headers or [],
    }
    if state is not None:
        scope["state"] = state
    return scope


async def _receive() -> ASGIMessage:
    return {"type": "http.request", "body": b"", "more_body": False}


def _run(
    app: ASGIApp,
    scope: ASGIScope,
    *,
    receive: ASGIReceive = _receive,
) -> list[ASGIMessage]:
    messages: list[ASGIMessage] = []

    async def send(message: ASGIMessage) -> None:
        messages.append(message)

    asyncio.run(app(scope, receive, send))
    return messages


def _header_values(messages: list[ASGIMessage], name: bytes) -> list[bytes]:
    headers = messages[0].get("headers") or []
    return [value for key, value in headers if bytes(key).lower() == name]


def _record() -> logging.LogRecord:
    return logging.LogRecord("app.test", logging.INFO, __file__, 1, "hello", (), None)


@pytest.mark.parametrize(
    "value",
    [
        "corr-123",
        "a",
        "a" * MAX_REQUEST_ID_LENGTH,
        "abc-123.def:456",
        str(uuid.uuid4()),
    ],
)
def test_valid_request_id_accepts_bounded_tokens(value: str) -> None:
    assert valid_request_id(value)


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        "   ",
        "a" * (MAX_REQUEST_ID_LENGTH + 1),
        "has space",
        "new\nline",
        "tab\tid",
        "släsh",
        "del\x7fid",
        "semi;colon",
    ],
)
def test_valid_request_id_rejects_unsafe_values(value: object) -> None:
    assert not valid_request_id(value)


def test_valid_request_id_custom_length_and_tightening_pattern() -> None:
    assert valid_request_id("a" * 10, max_length=10)
    assert not valid_request_id("a" * 11, max_length=10)
    pattern = re.compile(r"[A-Za-z]+")
    assert valid_request_id("abc", pattern=pattern)
    assert not valid_request_id("abc-1", pattern=pattern)
    # A loose custom pattern cannot admit non-ASCII or whitespace.
    assert not valid_request_id("ä", pattern=re.compile(r".+"))
    assert not valid_request_id("a b", pattern=re.compile(r".+"))


def test_valid_request_id_callable_validator_hook() -> None:
    validator = lambda value: value.startswith("corr-")  # noqa: E731
    assert valid_request_id("corr-1", validator=validator)
    assert not valid_request_id("other-1", validator=validator)
    # The base safety guard still runs before a custom validator.
    assert not valid_request_id("corr-ä", validator=lambda _value: True)
    assert not valid_request_id("x" * 5, max_length=4, validator=lambda _value: True)
    # A validator wins over a conflicting pattern.
    assert valid_request_id(
        "corr-1",
        pattern=re.compile(r"never"),
        validator=validator,
    )


def test_normalize_and_middleware_use_validator_and_generator_hooks() -> None:
    validator = lambda value: value.startswith("corr-")  # noqa: E731
    assert normalize_request_id("corr-1", validator=validator) == "corr-1"
    assert (
        normalize_request_id("other-1", validator=validator, generator=lambda: "corr-generated")
        == "corr-generated"
    )
    assert bounded_request_id("corr-1", validator=validator) == "corr-1"
    assert bounded_request_id("other-1", validator=validator) is None

    async def downstream(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})

    scope = _scope(headers=[(b"x-request-id", b"other-1")])
    messages = _run(
        RequestIdMiddleware(
            downstream,
            validator=validator,
            generator=lambda: "corr-hook",
        ),
        scope,
    )
    assert scope["state"]["request_id"] == "corr-hook"
    assert _header_values(messages, b"x-request-id") == [b"corr-hook"]


def test_normalize_request_id_echoes_or_generates() -> None:
    assert normalize_request_id("  corr-1  ") == "corr-1"
    assert normalize_request_id(None, generator=lambda: "gen-1") == "gen-1"
    assert normalize_request_id("bad id", generator=lambda: "gen-2") == "gen-2"
    generated = normalize_request_id(None)
    assert str(uuid.UUID(generated)) == generated
    assert normalize_request_id("x" * (MAX_REQUEST_ID_LENGTH + 1)) != "x" * (
        MAX_REQUEST_ID_LENGTH + 1
    )


def test_normalize_request_id_rejects_bad_configuration_and_generator() -> None:
    with pytest.raises(ValueError):
        normalize_request_id(None, max_length=0)
    with pytest.raises(ValueError):
        normalize_request_id(None, generator=lambda: "bad id")
    with pytest.raises(ValueError):
        normalize_request_id(None, max_length=3, generator=lambda: "too-long")


def test_bounded_request_id() -> None:
    assert bounded_request_id("ok-id_1:2") == "ok-id_1:2"
    assert bounded_request_id("x" * 129) is None
    assert bounded_request_id(None) is None
    assert bounded_request_id("bad id") is None


def test_request_id_filter_stamps_and_drops_spoofed_values() -> None:
    filter_ = RequestIdFilter()
    token = request_id_var.set("corr-unit")
    try:
        inside = _record()
        assert filter_.filter(inside) is True
        assert inside.request_id == "corr-unit"
    finally:
        request_id_var.reset(token)
    outside = _record()
    outside.request_id = "spoofed"
    assert filter_.filter(outside) is True
    assert "request_id" not in outside.__dict__


def test_middleware_echoes_valid_id_binds_state_and_resets_context() -> None:
    seen: dict[str, Any] = {}

    async def downstream(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        seen["var"] = current_request_id()
        seen["state"] = scope["state"]["request_id"]
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain")],
            }
        )
        await send({"type": "http.response.body", "body": b"ok"})

    scope = _scope(headers=[(b"x-request-id", b"  corr-direct  ")])
    messages = _run(RequestIdMiddleware(downstream), scope)
    assert seen == {"var": "corr-direct", "state": "corr-direct"}
    assert scope["state"]["request_id"] == "corr-direct"
    assert _header_values(messages, b"x-request-id") == [b"corr-direct"]
    assert current_request_id() is None


@pytest.mark.parametrize(
    "sent",
    [b"", b"   ", b"a" * 129, b"bad id with spaces", b"bad\r\nInjected-Header: evil"],
)
def test_middleware_replaces_invalid_ids_with_generated_uuid(sent: bytes) -> None:
    async def downstream(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})

    scope = _scope(headers=[(b"x-request-id", sent)])
    messages = _run(RequestIdMiddleware(downstream), scope)
    values = _header_values(messages, b"x-request-id")
    assert len(values) == 1
    generated = values[0].decode("latin-1")
    assert str(uuid.UUID(generated)) == generated
    assert scope["state"]["request_id"] == generated
    assert b"Injected" not in b"".join(values)


def test_middleware_replaces_downstream_duplicate_header() -> None:
    async def downstream(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"text/plain"),
                    (b"X-Request-ID", b"downstream-value"),
                ],
            }
        )

    messages = _run(
        RequestIdMiddleware(downstream),
        _scope(headers=[(b"x-request-id", b"corr-wins")]),
    )
    assert _header_values(messages, b"x-request-id") == [b"corr-wins"]
    assert dict(messages[0]["headers"])[b"content-type"] == b"text/plain"


def test_middleware_custom_hooks_and_state_options() -> None:
    captured: dict[str, Any] = {}

    async def responder(scope: ASGIScope, request_id: str, exc: BaseException) -> ProblemResponse:
        captured["scope"] = scope["path"]
        captured["request_id"] = request_id
        captured["exc"] = type(exc).__name__
        body = b'{"custom":true}'
        return ProblemResponse(
            status=503,
            body=body,
            headers=((b"content-type", b"application/json"),),
        )

    async def boom(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        raise RuntimeError("kaboom")

    scope = _scope(headers=[(b"x-request-id", b"corr-hook")], path="/boom")
    with pytest.raises(RuntimeError, match="kaboom"):
        _run(
            RequestIdMiddleware(
                boom,
                header_name="X-Request-ID",
                generator=lambda: "unused",
                error_responder=responder,
                bind_state=False,
            ),
            scope,
        )
    assert captured == {"scope": "/boom", "request_id": "corr-hook", "exc": "RuntimeError"}
    assert "state" not in scope

    async def ok(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        assert request_id_var.get() == "custom-1"
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"x-correlation-id", b"downstream")],
            }
        )

    messages = _run(
        RequestIdMiddleware(
            ok,
            header_name="x-correlation-id",
            pattern=re.compile(r"custom-\d+"),
            generator=lambda: "custom-1",
        ),
        _scope(state=None),
    )
    assert _header_values(messages, b"x-correlation-id") == [b"custom-1"]


def test_middleware_replaces_non_dict_state() -> None:
    seen: dict[str, Any] = {}

    async def downstream(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        seen["state"] = scope["state"]
        await send({"type": "http.response.start", "status": 200, "headers": []})

    messages = _run(
        RequestIdMiddleware(downstream),
        _scope(headers=[(b"x-request-id", b"corr-state")], state="bad"),
    )
    assert seen["state"] == {"request_id": "corr-state"}
    assert _header_values(messages, b"x-request-id") == [b"corr-state"]


def test_middleware_500_before_response_start_carries_problem_body_and_reraises() -> None:
    async def boom(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        raise RuntimeError("secret=boom")

    messages: list[ASGIMessage] = []

    async def send(message: ASGIMessage) -> None:
        messages.append(message)

    scope = _scope(headers=[(b"x-request-id", b"corr-500")], path="/api/boom")
    with pytest.raises(RuntimeError, match="secret=boom"):
        asyncio.run(RequestIdMiddleware(boom)(scope, _receive, send))

    assert messages[0]["status"] == 500
    assert _header_values(messages, b"x-request-id") == [b"corr-500"]
    assert _header_values(messages, b"content-type") == [b"application/problem+json"]
    assert _header_values(messages, b"content-length") == [
        str(len(messages[1]["body"])).encode("ascii")
    ]
    body = json.loads(messages[1]["body"])
    assert body == {
        "type": "about:blank",
        "title": "Internal Server Error",
        "status": 500,
        "detail": "Internal Server Error",
        "code": "internal_error",
        "request_id": "corr-500",
    }
    assert "instance" not in body
    assert "secret" not in messages[1]["body"].decode()
    assert current_request_id() is None


def test_middleware_default_500_omits_webhook_capability_path() -> None:
    async def boom(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        raise RuntimeError("boom")

    scope = _scope(
        headers=[(b"x-request-id", b"corr-webhook")],
        path="/webhook/planted-capability-token",
    )
    messages: list[ASGIMessage] = []

    async def send(message: ASGIMessage) -> None:
        messages.append(message)

    with pytest.raises(RuntimeError):
        asyncio.run(RequestIdMiddleware(boom)(scope, _receive, send))
    body = messages[1]["body"].decode()
    parsed = json.loads(body)
    assert "instance" not in parsed
    assert "planted-capability-token" not in body
    assert parsed["request_id"] == "corr-webhook"


def test_middleware_does_not_send_second_response_after_start() -> None:
    async def boom_after_start(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        raise RuntimeError("kaboom")

    messages: list[ASGIMessage] = []

    async def send(message: ASGIMessage) -> None:
        messages.append(message)

    scope = _scope(headers=[(b"x-request-id", b"corr-started")])
    with pytest.raises(RuntimeError, match="kaboom"):
        asyncio.run(RequestIdMiddleware(boom_after_start)(scope, _receive, send))
    assert len(messages) == 1
    assert _header_values(messages, b"x-request-id") == [b"corr-started"]


def test_middleware_websocket_binds_without_header_stamping() -> None:
    seen: dict[str, Any] = {}

    async def downstream(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        seen["var"] = current_request_id()
        seen["state"] = scope["state"]["request_id"]
        await send({"type": "websocket.accept"})

    scope = _scope(
        headers=[(b"x-request-id", b"corr-ws")],
        scope_type="websocket",
    )
    messages = _run(RequestIdMiddleware(downstream), scope)
    assert seen == {"var": "corr-ws", "state": "corr-ws"}
    assert messages == [{"type": "websocket.accept"}]
    assert current_request_id() is None


def test_middleware_lifespan_passes_through_untouched() -> None:
    seen: dict[str, Any] = {}

    async def downstream(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        seen["var"] = current_request_id()
        seen["state"] = scope.get("state")

    scope = _scope(scope_type="lifespan")
    messages = _run(RequestIdMiddleware(downstream), scope)
    assert seen == {"var": None, "state": None}
    assert messages == []


def test_middleware_construction_validation() -> None:
    async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        return None

    for invalid_name in ("", "bad header", "bad\r\nname", "colon:name", "\u00e4"):
        with pytest.raises(ValueError):
            RequestIdMiddleware(app, header_name=invalid_name)
    with pytest.raises(ValueError):
        RequestIdMiddleware(app, max_length=0)
    middleware = RequestIdMiddleware(app, header_name="X-Request_ID.1")
    assert middleware is not None


def test_concurrent_requests_do_not_cross_bind_request_ids() -> None:
    async def main() -> None:
        barrier = asyncio.Event()
        arrived = 0
        seen: dict[str, str | None] = {}

        def make_app(label: str) -> ASGIApp:
            async def app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
                nonlocal arrived
                arrived += 1
                if arrived == 2:
                    barrier.set()
                await barrier.wait()
                seen[label] = current_request_id()
                await send({"type": "http.response.start", "status": 200, "headers": []})

            return app

        async def run_one(label: str, request_id: bytes) -> list[ASGIMessage]:
            messages: list[ASGIMessage] = []

            async def send(message: ASGIMessage) -> None:
                messages.append(message)

            await RequestIdMiddleware(make_app(label))(
                _scope(headers=[(b"x-request-id", request_id)]),
                _receive,
                send,
            )
            return messages

        results = await asyncio.gather(
            run_one("one", b"corr-one"),
            run_one("two", b"corr-two"),
        )
        assert seen == {"one": "corr-one", "two": "corr-two"}
        assert [_header_values(item, b"x-request-id") for item in results] == [
            [b"corr-one"],
            [b"corr-two"],
        ]
        assert current_request_id() is None

    asyncio.run(main())


def test_custom_error_responder_is_awaited() -> None:
    async def responder(scope: ASGIScope, request_id: str, exc: BaseException) -> ProblemResponse:
        assert request_id == "corr-custom"
        assert isinstance(exc, ValueError)
        return ProblemResponse(
            status=500,
            body=b"custom-error",
            headers=((b"content-type", b"text/plain"),),
        )

    async def boom(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        raise ValueError("boom")

    async def main() -> None:
        messages: list[ASGIMessage] = []

        async def send(message: ASGIMessage) -> None:
            messages.append(message)

        with pytest.raises(ValueError):
            await RequestIdMiddleware(boom, error_responder=responder)(
                _scope(headers=[(b"x-request-id", b"corr-custom")]),
                _receive,
                send,
            )
        assert messages[0]["status"] == 500
        assert messages[1]["body"] == b"custom-error"
        assert _header_values(messages, b"x-request-id") == [b"corr-custom"]

    asyncio.run(main())


def test_custom_receive_and_send_typing_helpers() -> None:
    # Keep the exported ASGI aliases importable and usable in annotations.
    send: ASGISend = _dummy_send
    receive: ASGIReceive = _receive
    app: ASGIApp = RequestIdMiddleware(_dummy_app)
    assert callable(send) and callable(receive) and callable(app)


async def _dummy_send(message: ASGIMessage) -> None:
    return None


async def _dummy_app(scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
    return None
