"""Configurable redaction: golden shapes, rules, exemptions and filter behavior."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import pytest

from quoin_web.logging_config import JsonFormatter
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
        RedactionPolicy(placeholder="bad\nplaceholder")
    with pytest.raises(ValueError):
        RedactionPolicy(max_quoted_literal=0)
    with pytest.raises(ValueError):
        RedactionPolicy(extra_sensitive_keys=("",))


def test_rule_replacement_is_literal_not_a_regex_template() -> None:
    policy = RedactionPolicy(
        extra_rules=(
            RedactionRule(
                re.compile(r"SECRET-(?P<num>\d+)"),
                r"SECRET-\g<num>-\1-{placeholder}",
            ),
        )
    )
    assert policy.redact_text("SECRET-42") == r"SECRET-\g<num>-\1-[REDACTED]"
    literal_placeholder = RedactionPolicy(placeholder=r"\1")
    assert literal_placeholder.redact_text("password=hunter2") == r"password=\1"


def test_json_and_python_dict_quoted_keys_are_redacted() -> None:
    cases = [
        '{"password": "hunter2"}',
        '{"password":"hunter2","note":"ok"}',
        '{"password" : "hunter2"}',
        '{"password"\n:\n"hunter2"}',
        "{'password': 'hunter2', 'user': 'alice'}",
        '{ "password" : "hunter2", "token": "token-1" }',
        '{"token":"abc","client_secret":"def"}',
        '{"password": "a\\"b"}',
    ]
    for raw in cases:
        redacted = redact_text(raw)
        for secret in ("hunter2", "token-1", "abc", "def", 'a\\"b'):
            assert secret not in redacted, (raw, redacted)
        assert "[REDACTED]" in redacted


def test_non_sensitive_quoted_keys_still_redact_their_values() -> None:
    overlong = "a" * 70
    cases = [
        ('{"note": "my token is abc123"}', "abc123", "note", False),
        ('{"note": "password=hunter2: 1"}', "hunter2", "note", False),
        ("{'note': 'my token is abc123'}", "abc123", "note", False),
        (f'{{"note": "{overlong}"}}', overlong, "note", False),
        ("he said 'password=abc': x", "abc", "password=abc", True),
        ("he said 'password=abc: 1' end", "abc", "password=abc", True),
    ]
    for raw, secret, marker, marker_redacted in cases:
        redacted = redact_text(raw)
        assert secret not in redacted, (raw, redacted)
        assert "[REDACTED]" in redacted, (raw, redacted)
        if marker_redacted:
            assert marker not in redacted, (raw, redacted)
        else:
            assert marker in redacted, (raw, redacted)


def test_url_userinfo_raw_at_and_percent_encoded_boundaries() -> None:
    assert redact_text("postgres://user:p@ss@host/db") == "postgres://user:[REDACTED]@host/db"
    assert redact_text("postgres://user:p%2Fw@host/db") == "postgres://user:[REDACTED]@host/db"
    assert redact_text("postgres://user:pa:ss@host:5432/db") == (
        "postgres://user:[REDACTED]@host:5432/db"
    )
    # Raw "/", "?" and "#" terminate the URI authority per RFC 3986; reserved
    # characters in a password must be percent-encoded (%2F/%3F/%23).
    assert redact_text("postgres://user:p/w@host/db") == "postgres://user:p/w@host/db"
    assert redact_text("https://host:8080/path@x") == "https://host:8080/path@x"


def test_url_userinfo_truncated_or_hostless_urls_are_redacted() -> None:
    assert redact_text("postgres://user:secret@") == "postgres://user:[REDACTED]@"
    assert redact_text("postgres://user:secret@/") == "postgres://user:[REDACTED]@/"
    assert redact_text("postgres://user:secret@?x=1") == ("postgres://user:[REDACTED]@?x=1")
    assert redact_text("postgres://user:secret@#frag") == ("postgres://user:[REDACTED]@#frag")
    assert redact_text("postgres://user:p@ss@") == "postgres://user:[REDACTED]@"


def test_authorization_and_header_schemes_are_redacted_whole() -> None:
    cases = [
        ("Authorization: Token abc.def-123", ("abc.def-123",)),
        (
            'Authorization: Digest username="Mufasa", response="6629fae49393a05397450978507c4ef1"',
            ("Mufasa", "6629fae49393a05397450978507c4ef1"),
        ),
        ("Proxy-Authorization: NTLM abcdef012345", ("abcdef012345",)),
        ("Cookie: session=abc123; theme=dark", ("abc123", "dark")),
        ("Authorization: Negotiate abc def ghi", ("abc", "def", "ghi")),
        (
            'Digest username="Mufasa", response="6629fae49393a05397450978507c4ef1"',
            ("Mufasa", "6629fae49393a05397450978507c4ef1"),
        ),
        ('{"Authorization": "Token abc def"}', ("abc", "def")),
    ]
    for raw, secrets in cases:
        redacted = redact_text(raw)
        for secret in secrets:
            assert secret not in redacted, (raw, redacted)
        assert "[REDACTED]" in redacted
    assert redact_text("Digest of findings: all good") == "Digest of findings: all good"


class _StrLeaker:
    def __str__(self) -> str:
        return "password=object-str-secret"

    def __repr__(self) -> str:
        return "password=object-repr-secret"


class _StrRaisesReprLeaks:
    def __str__(self) -> str:
        raise RuntimeError("no str")

    def __repr__(self) -> str:
        return "secret=repr-secret"


class _Unstringable:
    def __str__(self) -> str:
        raise RuntimeError("no str")

    def __repr__(self) -> str:
        raise RuntimeError("no repr")


class _StrRaisingError(Exception):
    def __str__(self) -> str:
        raise RuntimeError("no str")


def test_objects_bytes_and_exceptions_become_redacted_text() -> None:
    assert redact_value(b"password=hunter2") == "password=[REDACTED]"
    assert redact_value(bytearray(b"token=abc123")) == "token=[REDACTED]"
    assert redact_value(memoryview(b"secret=mem-secret")) == "secret=[REDACTED]"
    assert redact_value(b"\xff password=leak") == "\ufffd password=[REDACTED]"

    exception = redact_value(ValueError("password=hunter2"))
    assert isinstance(exception, str)
    assert "hunter2" not in exception
    assert "ValueError:" in exception
    assert "password=[REDACTED]" in exception
    assert redact_value(_StrRaisingError()) == "_StrRaisingError"

    str_leaker = redact_value(_StrLeaker())
    assert isinstance(str_leaker, str)
    assert "object-str-secret" not in str_leaker
    assert "password=[REDACTED]" in str_leaker

    repr_leaker = redact_value(_StrRaisesReprLeaks())
    assert isinstance(repr_leaker, str)
    assert "repr-secret" not in repr_leaker
    assert "secret=[REDACTED]" in repr_leaker

    unstringable = redact_value(_Unstringable())
    assert unstringable == "<unstringifiable _Unstringable>"

    # Mapping keys are converted safely too.
    dangerous_key: dict[object, object] = {_StrLeaker(): "value"}
    redacted_mapping = redact_value(dangerous_key)
    assert "object-str-secret" not in json.dumps(redacted_mapping)


def test_placeholder_and_rule_control_paths() -> None:
    policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s password=%s"),)
    )
    record = _record("app.setup", "setup_token=%s password=%s", ("tok", "leak"))
    redacted = policy.exempted_message(record)
    assert redacted == "setup_token=[REDACTED] password=[REDACTED]"
    assert policy.render_message(record) == "setup_token=[REDACTED] password=[REDACTED]"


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

    policy = RedactionPolicy(exemptions=(prefix,))
    assert policy.exempted_message(_record("app.setup", "setup_token=tok")) == "setup_token=tok"
    assert policy.exempted_message(_record("app.other", "setup_token=tok")) is None
    assert policy.exempted_message(_record("app.setup", "other=1")) is None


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


def test_redaction_filter_keeps_exempt_message_but_redacts_other_content() -> None:
    policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s"),)
    )
    filter_ = RedactionFilter(policy=policy)
    record = _record("app.setup", "setup_token=%s", ("tok-bootstrap",))
    record.api_key = "extra-secret"
    record.exc_text = "password=exc-secret"
    assert filter_.filter(record) is True
    assert record.getMessage() == "setup_token=tok-bootstrap"
    assert record.api_key == "[REDACTED]"
    assert record.exc_text == "password=[REDACTED]"
    # Re-running the filter and rendering must not redact the marked message.
    assert filter_.filter(record) is True
    assert record.getMessage() == "setup_token=tok-bootstrap"
    assert policy.render_message(record) == "setup_token=tok-bootstrap"


def test_prefix_exemption_redacts_remainder_and_keeps_only_token_field() -> None:
    policy = RedactionPolicy(exemptions=(LogExemption("app.setup", message_prefix="setup_token="),))
    formatter_cases = [
        ("setup_token=setup-123 password=leak", "setup_token=setup-123", "leak"),
        ("setup_token=setup-123 other_token=other-456", "setup_token=setup-123", "other-456"),
        ('setup_token="quoted tok" password=leak', 'setup_token="quoted tok"', "leak"),
        ("setup_token= password=leak", "setup_token=", "leak"),
    ]
    formatter = JsonFormatter(service="myapp", version="1.0", policy=policy)
    for raw, preserved, secret in formatter_cases:
        record = _record("app.setup", raw)
        message = json.loads(formatter.format(record))["message"]
        assert preserved in message, (raw, message)
        assert secret not in message, (raw, message)
        if "password=leak" in raw:
            assert "password=[REDACTED]" in message

    # Template exemption with a suffix still redacts the suffix.
    suffix_policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s password=leak"),)
    )
    suffix_message = suffix_policy.exempted_message(
        _record("app.setup", "setup_token=%s password=leak", ("tok-1",))
    )
    assert suffix_message == "setup_token=tok-1 password=[REDACTED]"

    # Prefix exemption still redacts arguments, events extras and exceptions.
    filter_ = RedactionFilter(policy=policy)
    record = _record("app.setup", "setup_token=%s password=extra-leak", ("tok-2",))
    record.api_key = "extra-secret"
    record.exc_text = "password=exc-secret"
    assert filter_.filter(record) is True
    assert record.getMessage() == "setup_token=tok-2 password=[REDACTED]"
    assert record.api_key == "[REDACTED]"
    assert record.exc_text == "password=[REDACTED]"


def test_template_exemption_extracts_token_and_redacts_arg_remainder() -> None:
    policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s"),)
    )
    formatter = JsonFormatter(service="myapp", version="1.0", policy=policy)
    record = _record("app.setup", "setup_token=%s", ("tok-123 password=arg-leak",))
    message = json.loads(formatter.format(record))["message"]
    assert message == "setup_token=tok-123 password=[REDACTED]"

    other = _record("app.setup", "setup_token=%s", ("tok-456 other_token=other-leak",))
    other_message = json.loads(formatter.format(other))["message"]
    assert other_message == "setup_token=tok-456 other_token=[REDACTED]"

    filter_ = RedactionFilter(policy=policy)
    filtered = _record("app.setup", "setup_token=%s", ("tok-789 password=filter-leak",))
    assert filter_.filter(filtered) is True
    assert filtered.getMessage() == "setup_token=tok-789 password=[REDACTED]"


def test_reserved_contains_uvicorn_rendering_hint() -> None:
    assert "color_message" in RESERVED
    assert "request_id" not in RESERVED
