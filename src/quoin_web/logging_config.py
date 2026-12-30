"""Structured JSON logging helpers with the shared fleet field set.

Every JSON line is one object with ``timestamp`` (RFC 3339 UTC), ``level``,
``logger``, ``service``, ``version`` and ``message``, plus ``request_id`` only
while one is bound, caller ``extra=`` fields, and ``exception``/``stack`` when
present. Caller extras can never overwrite the core fields. Credential-shaped
values are redacted by :class:`~quoin_web.redaction.RedactionPolicy` at the
handler filter and again in the formatter.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal, TextIO, cast

from quoin_web.redaction import (
    DEFAULT_POLICY,
    RESERVED,
    RedactionFilter,
    RedactionPolicy,
)
from quoin_web.request_id import RequestIdFilter, request_id_var

CORE_KEYS: frozenset[str] = frozenset(
    {
        "timestamp",
        "level",
        "logger",
        "service",
        "version",
        "message",
        "request_id",
        "exception",
        "stack",
    }
)
MANAGED_LOGGERS: tuple[str, ...] = ("uvicorn", "uvicorn.error", "uvicorn.access")
StreamKind = Literal["stdout", "stderr"]


def _rfc3339_utc(epoch_seconds: float) -> str:
    return (
        datetime.fromtimestamp(epoch_seconds, UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


class JsonFormatter(logging.Formatter):
    """One JSON object per line in the shared fleet field set."""

    def __init__(
        self,
        *args: Any,
        service: str,
        version: str,
        policy: RedactionPolicy = DEFAULT_POLICY,
        core_keys: Collection[str] = CORE_KEYS,
        **kwargs: Any,
    ) -> None:
        # Uvicorn can inject ``use_colors`` into formatter dicts; JSON lines
        # never carry colour, so accept and drop it.
        kwargs.pop("use_colors", None)
        super().__init__(*args, **kwargs)
        if not service:
            raise ValueError("service must be non-empty")
        self._service = service
        self._version = version
        self._policy = policy
        self._core_keys = frozenset(CORE_KEYS) | frozenset(core_keys)

    def _json_default(self, value: Any) -> Any:
        redacted = self._policy.redact_value(value)
        if isinstance(redacted, (set, frozenset)):
            return self._policy.redact_text(repr(redacted))
        return redacted

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": _rfc3339_utc(record.created),
            "level": record.levelname,
            "logger": record.name,
            "service": self._service,
            "version": self._version,
            "message": self._policy.render_message(record),
        }
        for key, value in record.__dict__.items():
            if (
                key in self._core_keys
                or key in RESERVED
                or key in payload
                or key == "request_id"
                or key.startswith("_")
            ):
                continue
            payload[key] = self._policy.redact_value(value, key)
        request_id = request_id_var.get()
        if request_id:
            payload["request_id"] = request_id
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = self._policy.redact_text(self.formatException(record.exc_info))
        if record.stack_info:
            payload["stack"] = self._policy.redact_text(self.formatStack(record.stack_info))
        return json.dumps(
            payload,
            ensure_ascii=False,
            default=self._json_default,
        )


class _DynamicStreamHandler(logging.Handler):
    """Write to the current ``sys.stdout``/``sys.stderr`` on every emit."""

    def __init__(self, stream_name: StreamKind) -> None:
        super().__init__()
        self._stream_name = stream_name

    def emit(self, record: logging.LogRecord) -> None:
        try:
            stream = sys.stdout if self._stream_name == "stdout" else sys.stderr
            stream.write(self.format(record) + "\n")
            stream.flush()
        except Exception:  # noqa: BLE001 - logging must never break the app
            self.handleError(record)


def _resolve_level(level: str | int) -> int:
    if isinstance(level, int):
        return level
    resolved = logging.getLevelName(level.upper())
    if not isinstance(resolved, int):
        raise ValueError(f"Unknown log level: {level!r}")
    return resolved


def _existing_handler(logger: logging.Logger) -> logging.Handler | None:
    for handler in logger.handlers:
        if getattr(handler, "_quoin_web_handler", False):
            return handler
    return None


def configure_logging(
    level: str | int = "INFO",
    *,
    service: str,
    version: str,
    policy: RedactionPolicy = DEFAULT_POLICY,
    logger_name: str | None = None,
    stream: TextIO | StreamKind | None = None,
    noisy_loggers: Mapping[str, str | int] | None = None,
    managed_loggers: Sequence[str] = MANAGED_LOGGERS,
) -> logging.Handler:
    """Install/reuse the JSON handler and apply levels.

    Idempotent: repeated calls reuse this package's handler on the target
    logger and never remove handlers installed by an embedder or pytest.
    Defaults to the root logger and a dynamic stderr stream.
    """
    numeric_level = _resolve_level(level)
    target = logging.getLogger() if logger_name is None else logging.getLogger(logger_name)
    handler = _existing_handler(target)
    if handler is None:
        if isinstance(stream, str):
            if stream not in ("stdout", "stderr"):
                raise ValueError(f"Unknown stream: {stream!r}")
            handler = _DynamicStreamHandler(stream)
        elif stream is None:
            handler = _DynamicStreamHandler("stderr")
        else:
            handler = logging.StreamHandler(stream)
        cast(Any, handler)._quoin_web_handler = True
        target.addHandler(handler)
    handler.setFormatter(JsonFormatter(service=service, version=version, policy=policy))
    handler.filters = [
        item for item in handler.filters if not isinstance(item, (RequestIdFilter, RedactionFilter))
    ]
    handler.addFilter(RequestIdFilter())
    handler.addFilter(RedactionFilter(policy=policy))
    target.setLevel(numeric_level)
    for name in managed_loggers:
        logging.getLogger(name).setLevel(numeric_level)
    for name, noisy_level in (noisy_loggers or {}).items():
        logging.getLogger(name).setLevel(_resolve_level(noisy_level))
    return handler


def uvicorn_log_config(
    level: str | None = None,
    *,
    service: str,
    version: str,
    policy: RedactionPolicy = DEFAULT_POLICY,
) -> dict[str, Any]:
    """dictConfig mirroring uvicorn's defaults with JSON handlers."""
    log_level = _resolve_level("INFO" if level is None else level)
    formatter_args: dict[str, Any] = {
        "service": service,
        "version": version,
        "policy": policy,
    }
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {"()": "quoin_web.logging_config.JsonFormatter", **formatter_args},
            "access": {"()": "quoin_web.logging_config.JsonFormatter", **formatter_args},
        },
        "filters": {
            "request_id": {"()": "quoin_web.request_id.RequestIdFilter"},
            "redact": {
                "()": "quoin_web.redaction.RedactionFilter",
                "policy": policy,
            },
        },
        "handlers": {
            "default": {
                "formatter": "default",
                "class": "logging.StreamHandler",
                "stream": "ext://sys.stderr",
                "filters": ["request_id", "redact"],
            },
            "access": {
                "formatter": "access",
                "class": "logging.StreamHandler",
                "stream": "ext://sys.stdout",
                "filters": ["request_id", "redact"],
            },
        },
        "loggers": {
            "uvicorn": {"handlers": ["default"], "level": log_level, "propagate": False},
            "uvicorn.error": {"level": log_level},
            "uvicorn.access": {
                "handlers": ["access"],
                "level": log_level,
                "propagate": False,
            },
        },
    }
