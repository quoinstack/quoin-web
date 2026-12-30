"""Structured JSON logging formatter and configuration helpers."""

from __future__ import annotations

import io
import json
import logging
import logging.config
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import pytest

from quoin_web.logging_config import (
    CORE_KEYS,
    MANAGED_LOGGERS,
    JsonFormatter,
    configure_logging,
    uvicorn_log_config,
)
from quoin_web.redaction import LogExemption, RedactionFilter, RedactionPolicy
from quoin_web.request_id import RequestIdFilter, request_id_var

SHARED_FIELDS = {"timestamp", "level", "logger", "service", "version", "message"}
RFC3339_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def _record(
    *,
    name: str = "app.test",
    level: int = logging.INFO,
    msg: str = "hello",
    args: tuple[object, ...] = (),
    created: float = 1700000000.123,
    exc_info: Any = None,
    stack_info: str | None = None,
) -> logging.LogRecord:
    record = logging.LogRecord(
        name=name,
        level=level,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=args,
        exc_info=exc_info,
        sinfo=stack_info,
    )
    record.created = created
    return record


def _payloads(text: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@contextmanager
def _restore_logging(*names: str) -> Iterator[None]:
    saved: dict[str, tuple[list[logging.Handler], list[logging.Filter], int, bool]] = {}
    for name in names:
        logger = logging.getLogger(name)
        saved[name] = (
            list(logger.handlers),
            list(logger.filters),
            logger.level,
            logger.propagate,
        )
    try:
        yield
    finally:
        for name, (handlers, filters, level, propagate) in saved.items():
            logger = logging.getLogger(name)
            logger.handlers = handlers
            logger.filters = filters
            logger.setLevel(level)
            logger.propagate = propagate


def test_formatter_emits_golden_shared_field_set() -> None:
    created = datetime(2026, 12, 15, 1, 2, 3, 456000, tzinfo=UTC).timestamp()
    record = _record(msg="wrote %s rows", args=(3,), created=created)
    record.sink = "postgres"
    record.count = 3
    expected = {
        "timestamp": "2026-12-15T01:02:03.456Z",
        "level": "INFO",
        "logger": "app.test",
        "service": "myapp",
        "version": "1.2.3",
        "message": "wrote 3 rows",
        "sink": "postgres",
        "count": 3,
    }
    line = JsonFormatter(service="myapp", version="1.2.3").format(record)
    assert json.loads(line) == expected
    assert line == json.dumps(expected, ensure_ascii=False, default=str)
    assert set(CORE_KEYS) >= SHARED_FIELDS


def test_timestamp_is_rfc3339_utc_on_known_epochs() -> None:
    formatter = JsonFormatter(service="myapp", version="1.0")
    created = datetime(2026, 12, 15, 1, 2, 3, 456000, tzinfo=UTC).timestamp()
    timestamp = json.loads(formatter.format(_record(created=created)))["timestamp"]
    assert timestamp == "2026-12-15T01:02:03.456Z"
    assert RFC3339_UTC.fullmatch(timestamp)
    epoch = json.loads(formatter.format(_record(created=0.0)))["timestamp"]
    assert epoch == "1970-01-01T00:00:00.000Z"


def test_request_id_is_present_only_when_bound_and_not_spoofable() -> None:
    formatter = JsonFormatter(service="myapp", version="1.0")
    request_filter = RequestIdFilter()

    token = request_id_var.set("corr-456")
    try:
        record = _record()
        assert request_filter.filter(record) is True
        inside = json.loads(formatter.format(record))
    finally:
        request_id_var.reset(token)
    assert inside["request_id"] == "corr-456"
    assert set(inside) == SHARED_FIELDS | {"request_id"}

    outside_record = _record()
    outside_record.request_id = "spoofed"
    assert request_filter.filter(outside_record) is True
    assert "request_id" not in outside_record.__dict__
    outside = json.loads(formatter.format(outside_record))
    assert "request_id" not in outside
    assert set(outside) == SHARED_FIELDS

    # Even without the filter, a caller-supplied extra cannot spoof the field.
    unfiltered = _record()
    unfiltered.request_id = "spoofed"
    assert "request_id" not in json.loads(formatter.format(unfiltered))


def test_core_keys_cannot_be_overwritten_and_use_colors_is_dropped() -> None:
    formatter = JsonFormatter(service="myapp", version="1.0", use_colors=None)
    record = _record(created=1700000000.123)
    record.service = "evil"
    record.version = "0.0.0"
    record.timestamp = "1970-01-01T00:00:00Z"
    record.level = "BOGUS"
    record.logger = "bogus.logger"
    record.message = "spoofed"
    record.request_id = "spoofed"
    payload = json.loads(formatter.format(record))
    assert payload["service"] == "myapp"
    assert payload["version"] == "1.0"
    assert payload["level"] == "INFO"
    assert payload["logger"] == "app.test"
    assert payload["message"] == "hello"
    assert payload["timestamp"] != "1970-01-01T00:00:00Z"


def test_extras_exception_and_stack_are_preserved_and_redacted() -> None:
    class _LeakyObject:
        def __str__(self) -> str:
            return "password=object-secret"

    class _ReprOnlyObject:
        def __str__(self) -> str:
            raise RuntimeError("no str")

        def __repr__(self) -> str:
            return "secret=repr-secret"

    try:
        raise ValueError("boom password=hunter2")
    except ValueError:
        record = _record(
            level=logging.ERROR,
            exc_info=sys.exc_info(),
            stack_info="Stack (most recent call last):\n  token=abc123",
        )
    record.event_id = "evt-1"
    record.note = {"client_secret": "two words", "ok": True}
    record.api_key = "hidden"
    record._private = "password=left-alone"
    record.raw_bytes = b"password=bytes-secret"
    record.exception_object = RuntimeError("token=exception-secret")
    record.leaky_object = _LeakyObject()
    record.repr_object = _ReprOnlyObject()
    payload = json.loads(JsonFormatter(service="myapp", version="1.0").format(record))
    assert payload["event_id"] == "evt-1"
    assert payload["note"] == {"client_secret": "[REDACTED]", "ok": True}
    assert payload["api_key"] == "[REDACTED]"
    assert "_private" not in payload
    assert payload["raw_bytes"] == "password=[REDACTED]"
    assert "exception-secret" not in payload["exception_object"]
    assert payload["leaky_object"] == "password=[REDACTED]"
    assert "repr-secret" not in payload["repr_object"]
    assert "Traceback (most recent call last)" in payload["exception"]
    assert "hunter2" not in payload["exception"]
    assert "password=[REDACTED]" in payload["exception"]
    assert "abc123" not in payload["stack"]
    assert "token=[REDACTED]" in payload["stack"]


def test_formatter_serializes_set_and_frozenset_extras_safely() -> None:
    record = _record()
    record.tags = {"token=set-secret", "safe"}
    record.frozen = frozenset({"password=frozen-secret"})
    record.nested = {"items": {"secret=nested-secret"}}
    formatter = JsonFormatter(service="myapp", version="1.0")
    line = formatter.format(record)
    payload = json.loads(line)
    rendered = json.dumps(payload)
    for secret in ("set-secret", "frozen-secret", "nested-secret"):
        assert secret not in rendered
    assert "[REDACTED]" in rendered
    assert isinstance(payload["tags"], str)
    assert isinstance(payload["frozen"], str)
    assert isinstance(payload["nested"]["items"], str)

    class _Unknown:
        def __str__(self) -> str:
            return "password=unknown-secret"

    fallback = formatter._json_default(_Unknown())
    assert isinstance(fallback, str)
    assert "unknown-secret" not in fallback
    assert "password=[REDACTED]" in fallback


def test_message_is_redacted_and_scoped_exemption_survives() -> None:
    policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s"),)
    )
    formatter = JsonFormatter(service="myapp", version="1.0", policy=policy)
    redacted = json.loads(formatter.format(_record(msg="token=%s", args=("abc",))))
    assert redacted["message"] == "token=[REDACTED]"
    exempt = json.loads(
        formatter.format(_record(name="app.setup", msg="setup_token=%s", args=("tok-boot",)))
    )
    assert exempt["message"] == "setup_token=tok-boot"
    other_logger = json.loads(
        formatter.format(_record(name="app.other", msg="setup_token=%s", args=("tok-boot",)))
    )
    assert other_logger["message"] == "setup_token=[REDACTED]"


def test_custom_core_keys_extend_defaults_and_service_validation() -> None:
    formatter = JsonFormatter(service="myapp", version="1.0", core_keys=("custom",))
    record = _record()
    record.custom = "skip-me"
    record.service = "spoofed"
    record.version = "0.0.0"
    record.timestamp = "1970-01-01T00:00:00Z"
    record.level = "BOGUS"
    record.logger = "bogus.logger"
    record.message = "spoofed"
    payload = json.loads(formatter.format(record))
    assert "custom" not in payload
    assert payload["service"] == "myapp"
    assert payload["version"] == "1.0"
    assert payload["level"] == "INFO"
    assert payload["logger"] == "app.test"
    assert payload["message"] == "hello"
    assert payload["timestamp"] != "1970-01-01T00:00:00Z"
    with pytest.raises(ValueError):
        JsonFormatter(service="", version="1.0")


def test_configure_logging_installs_once_and_writes_json_lines(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _restore_logging("", *MANAGED_LOGGERS, "app.noisy", "app.numeric", "app.fixed"):
        sentinel = logging.StreamHandler(io.StringIO())
        logging.getLogger().addHandler(sentinel)
        handler = configure_logging(
            "INFO",
            service="myapp",
            version="1.0",
            noisy_loggers={"app.noisy": "ERROR", "app.numeric": logging.WARNING},
        )
        assert handler in logging.getLogger().handlers
        assert sentinel in logging.getLogger().handlers
        assert logging.getLogger().level == logging.INFO
        for name in MANAGED_LOGGERS:
            assert logging.getLogger(name).level == logging.INFO
        assert logging.getLogger("app.noisy").level == logging.ERROR
        assert logging.getLogger("app.numeric").level == logging.WARNING
        assert isinstance(handler.formatter, JsonFormatter)
        assert any(isinstance(item, RequestIdFilter) for item in handler.filters)
        assert any(isinstance(item, RedactionFilter) for item in handler.filters)

        logging.getLogger("app.test").info("configured line", extra={"k": 1})
        output = capsys.readouterr().err
        payload = _payloads(output)[-1]
        assert payload["message"] == "configured line"
        assert payload["service"] == "myapp"
        assert payload["version"] == "1.0"
        assert payload["k"] == 1

        again = configure_logging("DEBUG", service="myapp", version="1.0")
        assert again is handler
        root_json_handlers = [
            item
            for item in logging.getLogger().handlers
            if getattr(item, "_quoin_web_handler", False)
        ]
        assert len(root_json_handlers) == 1
        assert logging.getLogger().level == logging.DEBUG
        assert len([item for item in again.filters if isinstance(item, RequestIdFilter)]) == 1
        assert len([item for item in again.filters if isinstance(item, RedactionFilter)]) == 1

        fixed_stream = io.StringIO()
        fixed = configure_logging(
            "INFO",
            service="myapp",
            version="1.0",
            logger_name="app.fixed",
            stream=fixed_stream,
        )
        assert fixed is not None
        logging.getLogger("app.fixed").info("to fixed stream")
        assert _payloads(fixed_stream.getvalue())[0]["message"] == "to fixed stream"


def test_configure_logging_supports_dynamic_stdout_and_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with _restore_logging("", "app.out", "app.err"):
        configure_logging(
            "INFO", service="myapp", version="1.0", logger_name="app.out", stream="stdout"
        )
        logging.getLogger("app.out").info("out line")
        out_payload = _payloads(capsys.readouterr().out)[-1]
        assert out_payload["message"] == "out line"

        configure_logging("INFO", service="myapp", version="1.0", logger_name="app.err")
        logging.getLogger("app.err").info("err line")
        err_payload = _payloads(capsys.readouterr().err)[-1]
        assert err_payload["message"] == "err line"


def test_configure_logging_rejects_invalid_level_and_stream() -> None:
    with _restore_logging("", "app.bad"):
        with pytest.raises(ValueError):
            configure_logging("bogus", service="myapp", version="1.0")
        with pytest.raises(ValueError):
            configure_logging(
                "INFO",
                service="myapp",
                version="1.0",
                logger_name="app.bad",
                stream="bogus",  # type: ignore[arg-type]
            )


def test_dynamic_handler_emit_failure_never_breaks_the_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _restore_logging("", "app.broken"):
        configure_logging("INFO", service="myapp", version="1.0", logger_name="app.broken")
        logger = logging.getLogger("app.broken")

        class _BrokenStream:
            def write(self, _text: str) -> int:
                raise OSError("closed")

        monkeypatch.setattr(sys, "stderr", _BrokenStream())
        monkeypatch.setattr(logging, "raiseExceptions", False)
        logger.info("must not raise")


def test_uvicorn_log_config_dictconfig_installs_json_handlers() -> None:
    with _restore_logging(*MANAGED_LOGGERS):
        policy = RedactionPolicy(placeholder="***")
        config = uvicorn_log_config("DEBUG", service="myapp", version="1.0", policy=policy)
        logging.config.dictConfig(config)
        for name in MANAGED_LOGGERS:
            for handler in logging.getLogger(name).handlers:
                assert isinstance(handler.formatter, JsonFormatter)
                assert any(isinstance(item, RequestIdFilter) for item in handler.filters)
                assert any(
                    isinstance(item, RedactionFilter) and item._policy is policy
                    for item in handler.filters
                )
        assert logging.getLogger("uvicorn").level == logging.DEBUG
        assert logging.getLogger("uvicorn.access").handlers

        default_config = uvicorn_log_config(service="myapp", version="1.0")
        assert default_config["loggers"]["uvicorn"]["level"] == logging.INFO
        with pytest.raises(ValueError):
            uvicorn_log_config("bogus", service="myapp", version="1.0")
