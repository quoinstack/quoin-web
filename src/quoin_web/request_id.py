"""Request-id correlation: bounded validation, context filter and raw ASGI middleware.

The client-supplied ``X-Request-ID`` is untrusted. The default validator
accepts a bounded ASCII token and the middleware replaces anything else with
a freshly generated server id before it reaches logs, response headers or
request state. Validation and generation are injectable hooks, as is the
500 responder used when a downstream exception escapes before the response
starts.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from contextvars import ContextVar
from typing import Any

from quoin_web.problems import ProblemResponse, build_problem_response, validate_header_name

REQUEST_ID_HEADER = "x-request-id"
MAX_REQUEST_ID_LENGTH = 128

_DEFAULT_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")

ASGIMessage = MutableMapping[str, Any]
ASGIScope = MutableMapping[str, Any]
ASGIReceive = Callable[[], Awaitable[ASGIMessage]]
ASGISend = Callable[[ASGIMessage], Awaitable[None]]
ASGIApp = Callable[[ASGIScope, ASGIReceive, ASGISend], Awaitable[None]]

request_id_var: ContextVar[str | None] = ContextVar("quoin_web_request_id", default=None)


def current_request_id() -> str | None:
    """Return the request id bound to the current context, if any."""
    return request_id_var.get()


def _new_request_id() -> str:
    return str(uuid.uuid4())


RequestIdValidator = Callable[[str], bool]


def valid_request_id(
    value: object,
    *,
    max_length: int = MAX_REQUEST_ID_LENGTH,
    pattern: re.Pattern[str] | None = None,
    validator: RequestIdValidator | None = None,
) -> bool:
    """Whether *value* fits the bounded, header-safe request-id contract.

    A custom ``pattern`` or ``validator`` can only tighten the built-in ASCII/
    printable/no-whitespace/``max_length`` guard; it can never admit non-ASCII
    or control characters. When both are supplied, ``validator`` wins.
    """
    if not isinstance(value, str) or not (0 < len(value) <= max_length):
        return False
    if not value.isascii() or not value.isprintable() or any(ch.isspace() for ch in value):
        return False
    if validator is not None:
        return bool(validator(value))
    matcher = _DEFAULT_PATTERN if pattern is None else pattern
    return matcher.fullmatch(value) is not None


def normalize_request_id(
    raw: str | None,
    *,
    max_length: int = MAX_REQUEST_ID_LENGTH,
    pattern: re.Pattern[str] | None = None,
    validator: RequestIdValidator | None = None,
    generator: Callable[[], str] | None = None,
) -> str:
    """Echo a valid inbound id (trimmed) or generate a fresh server id.

    Raises ``ValueError`` when a custom generator returns a value that does
    not satisfy the validator, so a misconfigured generator can never emit an
    unsafe header.
    """
    if max_length < 1:
        raise ValueError("max_length must be at least 1")
    candidate = (raw or "").strip()
    if valid_request_id(candidate, max_length=max_length, pattern=pattern, validator=validator):
        return candidate
    generate = _new_request_id if generator is None else generator
    generated = generate()
    if not valid_request_id(generated, max_length=max_length, pattern=pattern, validator=validator):
        raise ValueError("request-id generator returned an invalid value")
    return generated


def bounded_request_id(
    raw: object,
    *,
    max_length: int = MAX_REQUEST_ID_LENGTH,
    pattern: re.Pattern[str] | None = None,
    validator: RequestIdValidator | None = None,
) -> str | None:
    """Return *raw* only when it fits the request-id contract (for audit copies)."""
    if isinstance(raw, str) and valid_request_id(
        raw, max_length=max_length, pattern=pattern, validator=validator
    ):
        return raw
    return None


class RequestIdFilter(logging.Filter):
    """Stamp the bound request id onto each record; never caller-spoofable.

    Inside a request the bound context value replaces any caller-supplied
    ``request_id`` extra; outside a request the attribute is removed so a
    JSON formatter omits the field entirely.
    """

    def __init__(self, name: str = "") -> None:
        super().__init__(name)

    def filter(self, record: logging.LogRecord) -> bool:
        request_id = request_id_var.get()
        if request_id:
            record.request_id = request_id
        else:
            record.__dict__.pop("request_id", None)
        return True


ErrorResponder = Callable[[ASGIScope, str, BaseException], Awaitable[ProblemResponse]]


async def default_error_responder(
    scope: ASGIScope,
    request_id: str,
    exc: BaseException,
) -> ProblemResponse:
    """Build the default canonical 500 problem response (never leaks *exc*).

    The raw request path is deliberately omitted from ``instance``: paths can
    carry capability tokens (for example ``/webhook/<token>``). Hosts that
    want an instance path can supply a custom ``error_responder`` hook with a
    path redactor.
    """
    del scope, exc
    return build_problem_response(
        status=500,
        detail="Internal Server Error",
        code="internal_error",
        title="Internal Server Error",
        request_id=request_id,
    )


class RequestIdMiddleware:
    """Raw-ASGI honor-or-generate ``X-Request-ID`` middleware.

    HTTP responses always gain exactly one request-id header (a downstream
    duplicate is replaced). The id is bound in :data:`request_id_var` and in
    ``scope["state"]["request_id"]`` for the request's lifetime, reset in
    ``finally``. If an exception escapes before ``http.response.start``, the
    configured 500 responder writes a problem response with the same id and
    the exception is still re-raised. WebSocket scopes are bound and reset
    without response stamping; lifespan scopes pass through untouched.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        header_name: str = REQUEST_ID_HEADER,
        max_length: int = MAX_REQUEST_ID_LENGTH,
        pattern: re.Pattern[str] | None = None,
        validator: RequestIdValidator | None = None,
        generator: Callable[[], str] | None = None,
        error_responder: ErrorResponder | None = None,
        bind_state: bool = True,
    ) -> None:
        validate_header_name(header_name)
        if max_length < 1:
            raise ValueError("max_length must be at least 1")
        self.app = app
        self._header_name = header_name.lower().encode("latin-1")
        self._max_length = max_length
        self._pattern = pattern
        self._validator = validator
        self._generator = generator
        self._error_responder = (
            default_error_responder if error_responder is None else error_responder
        )
        self._bind_state = bind_state

    def _inbound_header(self, scope: ASGIScope) -> str | None:
        for raw_name, raw_value in scope.get("headers") or ():
            if bytes(raw_name).lower() == self._header_name:
                return bytes(raw_value).decode("latin-1")
        return None

    async def __call__(self, scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        request_id = normalize_request_id(
            self._inbound_header(scope),
            max_length=self._max_length,
            pattern=self._pattern,
            validator=self._validator,
            generator=self._generator,
        )
        if self._bind_state:
            state = scope.get("state")
            if not isinstance(state, dict):
                state = {}
                scope["state"] = state
            state["request_id"] = request_id

        token = request_id_var.set(request_id)
        is_http = scope_type == "http"
        response_started = False

        async def send_with_request_id(message: ASGIMessage) -> None:
            nonlocal response_started
            if is_http and message.get("type") == "http.response.start":
                response_started = True
                headers = [
                    (name, value)
                    for name, value in (message.get("headers") or [])
                    if bytes(name).lower() != self._header_name
                ]
                headers.append((self._header_name, request_id.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        except Exception as exc:
            if is_http and not response_started:
                response = await self._error_responder(scope, request_id, exc)
                await send_with_request_id(
                    {
                        "type": "http.response.start",
                        "status": response.status,
                        "headers": list(response.headers),
                    }
                )
                await send_with_request_id({"type": "http.response.body", "body": response.body})
            raise
        finally:
            request_id_var.reset(token)
