"""Configurable redaction: golden shapes, rules, exemptions and filter behavior."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import pytest

from quoin_web.redaction import (
    DEFAULT_PLACEHOLDER,
    DEFAULT_POLICY,
    RESERVED,
    LogExemption,
    RedactionFilter,
    RedactionPolicy,
    RedactionRule,
    redact_text,
    redact_value,
)


def _record(
    name: str = "app.test",
    msg: object = "hello",
    args: Any = (),
) -> logging.LogRecord:
    return logging.LogRecord(name, logging.INFO, __file__, 1, msg, args, None)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("password=hunter2", "password=[REDACTED]"),
        ('password="hunter2"', "password=[REDACTED]"),
        ("password='hunter2'", "password=[REDACTED]"),
        ('client_secret: "two words"', "client_secret: [REDACTED]"),
        ("api_key='a b c'", "api_key=[REDACTED]"),
        ("Authorization: Bearer abc.def-123", "Authorization: [REDACTED]"),
        ("postgres://user:pw@db:5432/app", "postgres://user:[REDACTED]@db:5432/app"),
        ("Bearer sk-live-abc.DEF_123", "Bearer [REDACTED]"),
        ("short 'identifier' stays", "short 'identifier' stays"),
        ('note="hello world"', 'note="hello world"'),
        ("GET /api/v1/tasks/6f1c -> 200 in 12.5ms", "GET /api/v1/tasks/6f1c -> 200 in 12.5ms"),
    ],
)
def test_redact_text_golden(raw: str, expected: str) -> None:
    assert redact_text(raw) == expected


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("postgresql://user:hunter2@db:5432/app", "hunter2"),
        ("DATABASE_URL=postgresql://user:hunter2@db:5432/app", "hunter2"),
        ("master_key=abc123", "abc123"),
        ("client_secret=s3cr3t", "s3cr3t"),
        ("Authorization=Bearer abc.def-123", "abc.def-123"),
        ("dispatch_session=xyzsecret", "xyzsecret"),
        ("csrf=csrfsecret1", "csrfsecret1"),
        ("setup_token=tok1 other_token=tok2", "tok1"),
        ("setup_token=tok1 other_token=tok2", "tok2"),
        ("/path?token=abc&next=1", "abc"),
        ("/path?next=1&token=abc", "abc"),
        ('value "my token is hunter2" end', "hunter2"),
        ('x "' + "a" * 65 + '"', "a" * 65),
    ],
)
def test_redact_text_removes_fleet_secret_vocabulary(raw: str, secret: str) -> None:
    redacted = redact_text(raw)
    assert secret not in redacted
    assert "[REDACTED]" in redacted


def test_redact_text_is_idempotent() -> None:
    once = redact_text("password=hunter2 postgres://u:p@h/db")
    assert redact_text(once) == once


def test_default_policy_has_no_exemptions_and_redacts_setup_tokens() -> None:
    assert DEFAULT_POLICY.exemptions == ()
    assert DEFAULT_PLACEHOLDER == "[REDACTED]"
    assert redact_text("setup_token=tok-123") == "setup_token=[REDACTED]"


def test_redact_value_redacts_sensitive_keys_wholesale() -> None:
    assert redact_value("anything", "oidc_client_secret") == "[REDACTED]"
    assert redact_value({"db_password": "x", "note": "ok"}, "config") == {
        "db_password": "[REDACTED]",
        "note": "ok",
    }
    assert redact_value("x", "apiKey") == "[REDACTED]"
    assert redact_value("x", "x-api-key") == "[REDACTED]"


def test_redact_value_recurses_and_preserves_container_types() -> None:
    value = {
        "api_key": "x",
        "note": "token=abc",
        "nested": {"password": "y"},
        "items": ["secret=z", {"nested_token": "abc"}, 3, None, True],
        "pair": ("token=xyz",),
        "tags": {"secret=def"},
        "frozen": frozenset({"token=ghi"}),
        "count": 3,
    }
    redacted = redact_value(value)
    assert isinstance(redacted, dict)
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["note"] == "token=[REDACTED]"
    assert redacted["nested"] == {"password": "[REDACTED]"}
    assert isinstance(redacted["items"], list)
    assert redacted["items"][0] == "secret=[REDACTED]"
    assert isinstance(redacted["items"][1], dict)
    assert redacted["items"][1]["nested_token"] == "[REDACTED]"
    assert isinstance(redacted["pair"], tuple)
    assert redacted["pair"] == ("token=[REDACTED]",)
    assert isinstance(redacted["tags"], set)
    assert redacted["tags"] == {"secret=[REDACTED]"}
    assert isinstance(redacted["frozen"], frozenset)
    assert redacted["frozen"] == frozenset({"token=[REDACTED]"})
    assert redacted["count"] == 3
    rendered = json.dumps(redacted, default=str)
    for secret in ("s3cr3t", "hunter2", "abc", "xyz", "def", "ghi"):
        assert secret not in rendered


def test_custom_placeholder_and_rules() -> None:
    policy = RedactionPolicy(
        placeholder="***",
        extra_rules=(
            RedactionRule(re.compile(r"\bdos_[A-Za-z0-9_-]{8,}"), "dos_{placeholder}"),
            RedactionRule(re.compile(r"OPAQUE-\d+")),
        ),
    )
    assert policy.redact_text("dos_ABCDEFGH123 and OPAQUE-42 password=secret") == (
        "dos_*** and *** password=***"
    )
    value = policy.redact_value({"note": "dos_ABCDEFGH123"}, "note")
    assert value == {"note": "dos_***"}


def test_extra_sensitive_keys_and_custom_pattern() -> None:
    policy = RedactionPolicy(extra_sensitive_keys=("vault_handle",))
    assert policy.redact_value({"vault_handle": "opaque", "ok": 1}) == {
        "vault_handle": "[REDACTED]",
        "ok": 1,
    }
    custom = RedactionPolicy(sensitive_key_pattern=re.compile(r"only_this", re.IGNORECASE))
    assert custom.redact_value("x", "ONLY_THIS") == "[REDACTED]"
    assert custom.redact_value("x", "password") == "x"


def test_policy_validation_rejects_unsafe_configuration() -> None:
    with pytest.raises(ValueError):
        RedactionPolicy(placeholder="")
    with pytest.raises(ValueError):
        RedactionPolicy(max_quoted_literal=0)
    with pytest.raises(ValueError):
        RedactionPolicy(extra_sensitive_keys=("",))


def test_log_exemption_validation_and_matching() -> None:
    with pytest.raises(ValueError):
        LogExemption("")
    with pytest.raises(ValueError):
        LogExemption("app.setup")
    with pytest.raises(ValueError):
        LogExemption("app.setup", message_template="x", message_prefix="y")
    with pytest.raises(ValueError):
        LogExemption("app.setup", message_template="")
    with pytest.raises(ValueError):
        LogExemption("app.setup", message_prefix="")

    template = LogExemption("app.setup", message_template="setup_token=%s")
    assert template.matches(_record("app.setup", "setup_token=%s", ("tok",)))
    assert not template.matches(_record("app.other", "setup_token=%s", ("tok",)))
    assert not template.matches(_record("app.setup", "other_token=%s", ("tok",)))

    prefix = LogExemption("app.setup", message_prefix="setup_token=")
    assert prefix.matches(_record("app.setup", "setup_token=%s", ("tok",)))
    assert not prefix.matches(_record("app.setup", "other=1"))


def test_policy_is_exempt_uses_configured_exemptions() -> None:
    policy = RedactionPolicy(
        exemptions=(
            LogExemption("a.setup", message_template="setup_token=%s"),
            LogExemption("b.setup", message_prefix="setup_token="),
        )
    )
    assert policy.is_exempt(_record("a.setup", "setup_token=%s", ("x",)))
    assert policy.is_exempt(_record("b.setup", "setup_token=abc"))
    assert not policy.is_exempt(_record("c.setup", "setup_token=abc"))


def test_redaction_filter_redacts_args_extras_and_exc_text() -> None:
    policy = RedactionPolicy(
        extra_sensitive_keys=("custom_secret",),
        extra_rules=(RedactionRule(re.compile(r"TOK-[0-9]+"), "<hidden>"),),
    )
    filter_ = RedactionFilter(policy=policy)

    record = _record("app.test", "value %s", ("password=hunter2",))
    record.api_key = "extra-secret"
    record.config = {"custom_secret": "opaque", "ok": "token=abc"}
    record._private_note = "password=untouched"
    record.color_message = "password=color"
    record.exc_text = "trace password=exc-secret"
    record.request_id = "keep-me"

    assert filter_.filter(record) is True
    assert record.getMessage() == "value password=[REDACTED]"
    assert record.api_key == "[REDACTED]"
    assert record.config == {"custom_secret": "[REDACTED]", "ok": "token=[REDACTED]"}
    assert record._private_note == "password=untouched"
    assert record.color_message == "password=color"
    assert record.exc_text == "trace password=[REDACTED]"
    assert record.request_id == "keep-me"

    mapping_record = _record("app.test", "%(token)s", {"token": "abc", "note": "x"})
    assert filter_.filter(mapping_record) is True
    assert mapping_record.args == {"token": "[REDACTED]", "note": "x"}

    no_args = _record("app.test", "literal password=hunter2 TOK-123", None)
    assert filter_.filter(no_args) is True
    assert no_args.msg == "literal password=[REDACTED] <hidden>"
    assert no_args.args is None


def test_redaction_filter_leaves_exempt_record_untouched() -> None:
    policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s"),)
    )
    filter_ = RedactionFilter(policy=policy)
    record = _record("app.setup", "setup_token=%s", ("tok-bootstrap",))
    record.api_key = "keep?"
    assert filter_.filter(record) is True
    assert record.getMessage() == "setup_token=tok-bootstrap"
    assert record.api_key == "keep?"


def test_reserved_contains_uvicorn_rendering_hint() -> None:
    assert "color_message" in RESERVED
    assert "request_id" not in RESERVED
