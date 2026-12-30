"""Configurable secret redaction for structured logging (standard library only).

The default policy scrubs credential-shaped values from free text and treats a
mapping key that names a credential as wholly secret. Applications can extend
the policy with extra patterns, extra sensitive key names, a custom placeholder
and explicitly scoped log-record exemptions. There are no exemptions by
default: an application that intentionally logs a one-time bootstrap token
must opt in with an exact :class:`LogExemption` for that logger and template.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

DEFAULT_PLACEHOLDER = "[REDACTED]"

#: ``LogRecord`` attribute names that are logging machinery, not caller extras.
RESERVED: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "color_message",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)

_SENSITIVE_VOCABULARY = (
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "credential",
    "authorization",
    r"api[_-]?key",
    r"access[_-]?token",
    "cookie",
    "session",
    "csrf",
    r"master[_-]?key",
    r"database[_-]?url",
    r"private[_-]?key",
)
_DEFAULT_SENSITIVE_KEY = "|".join(_SENSITIVE_VOCABULARY)
_SENSITIVE_KEY = re.compile(rf"(?i)(?<![a-z0-9])(?:{_DEFAULT_SENSITIVE_KEY})(?![a-z0-9])")

_KEY_VALUE = re.compile(
    rf"(?i)(?P<prefix>(?<![a-z0-9])[a-z0-9_.-]*?(?:{_DEFAULT_SENSITIVE_KEY})"
    r"[a-z0-9_.-]*\s*[:=]\s*)"
    r"(?P<value>(?:(?:bearer|basic|digest)\s+)?"
    r"(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^\s,;&\"']+))"
)
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+):([^@\s/]+)@")
_BEARER = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]+")
_QUOTED = re.compile(r"'([^'\\]|\\.)*'|\"([^\"\\]|\\.)*\"")
_QUOTED_SECRET = re.compile(
    r"(?i)(token|secret|password|passwd|pwd|credential|api[_-]?key|bearer|"
    r"authorization|cookie|master[_-]?key|database[_-]?url|private[_-]?key)"
)


@dataclass(frozen=True, slots=True)
class RedactionRule:
    """An application-specific regex rule applied after the built-in rules.

    ``replacement`` is a regex replacement string; the ``{placeholder}`` token
    expands to the active policy placeholder, so prefix-preserving rules can
    be written as ``r"dos_{placeholder}"``.
    """

    pattern: re.Pattern[str]
    replacement: str | None = None

    def apply(self, text: str, placeholder: str) -> str:
        replacement = (
            placeholder
            if self.replacement is None
            else self.replacement.replace("{placeholder}", placeholder)
        )
        return self.pattern.sub(replacement, text)


@dataclass(frozen=True, slots=True)
class LogExemption:
    """A narrowly scoped log-record exemption from redaction.

    Matching is exact on the logger name and on either the raw message
    template (``record.msg``, before ``%`` formatting) or the rendered message
    prefix. Provide exactly one of ``message_template`` or ``message_prefix``.
    """

    logger_name: str
    message_template: str | None = None
    message_prefix: str | None = None

    def __post_init__(self) -> None:
        if not self.logger_name:
            raise ValueError("LogExemption logger_name must be non-empty")
        if (self.message_template is None) == (self.message_prefix is None):
            raise ValueError(
                "LogExemption requires exactly one of message_template or message_prefix"
            )
        if self.message_template is not None and not self.message_template:
            raise ValueError("LogExemption message_template must be non-empty")
        if self.message_prefix is not None and not self.message_prefix:
            raise ValueError("LogExemption message_prefix must be non-empty")

    def matches(self, record: logging.LogRecord) -> bool:
        if record.name != self.logger_name:
            return False
        if self.message_template is not None:
            return record.msg == self.message_template
        assert self.message_prefix is not None
        return record.getMessage().startswith(self.message_prefix)


def _compile_sensitive_key(extra_sensitive_keys: tuple[str, ...]) -> re.Pattern[str]:
    terms = [_DEFAULT_SENSITIVE_KEY]
    for key in extra_sensitive_keys:
        if not key:
            raise ValueError("extra_sensitive_keys entries must be non-empty")
        terms.append(re.escape(key))
    return re.compile(rf"(?i)(?<![a-z0-9])(?:{'|'.join(terms)})(?![a-z0-9])")


@dataclass(frozen=True, slots=True)
class RedactionPolicy:
    """Immutable redaction configuration with safe credential-shape defaults."""

    placeholder: str = DEFAULT_PLACEHOLDER
    extra_rules: tuple[RedactionRule, ...] = ()
    extra_sensitive_keys: tuple[str, ...] = ()
    exemptions: tuple[LogExemption, ...] = ()
    max_quoted_literal: int = 64
    sensitive_key_pattern: re.Pattern[str] | None = None
    _sensitive_key: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.placeholder:
            raise ValueError("RedactionPolicy placeholder must be non-empty")
        if self.max_quoted_literal < 1:
            raise ValueError("RedactionPolicy max_quoted_literal must be at least 1")
        pattern = self.sensitive_key_pattern
        if pattern is None:
            pattern = _compile_sensitive_key(self.extra_sensitive_keys)
        object.__setattr__(self, "_sensitive_key", pattern)

    def is_exempt(self, record: logging.LogRecord) -> bool:
        """Whether *record* matches one of the explicitly configured exemptions."""
        return any(exemption.matches(record) for exemption in self.exemptions)

    def _redact_quoted(self, match: re.Match[str]) -> str:
        literal = match.group(0)
        inner = literal[1:-1]
        if _QUOTED_SECRET.search(inner) or len(inner) > self.max_quoted_literal:
            return self.placeholder
        return literal

    def redact_text(self, text: str) -> str:
        """Scrub credential-shaped values from free text."""
        placeholder = self.placeholder
        redacted = _URL_USERINFO.sub(lambda match: f"{match.group(1)}:{placeholder}@", text)
        redacted = _BEARER.sub(lambda match: f"{match.group(1)} {placeholder}", redacted)
        redacted = _KEY_VALUE.sub(lambda match: f"{match.group('prefix')}{placeholder}", redacted)
        redacted = _QUOTED.sub(self._redact_quoted, redacted)
        for rule in self.extra_rules:
            redacted = rule.apply(redacted, placeholder)
        return redacted

    def redact_value(self, value: Any, key: str | None = None) -> Any:
        """Recursively scrub *value*; a sensitive key hides the value wholesale."""
        if key is not None and self._sensitive_key.search(key):
            return self.placeholder
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, Mapping):
            return {
                str(item_key): self.redact_value(item, str(item_key))
                for item_key, item in value.items()
            }
        if isinstance(value, tuple):
            return tuple(self.redact_value(item) for item in value)
        if isinstance(value, list):
            return [self.redact_value(item) for item in value]
        if isinstance(value, set):
            return {self.redact_value(item) for item in value}
        if isinstance(value, frozenset):
            return frozenset(self.redact_value(item) for item in value)
        return value


DEFAULT_POLICY = RedactionPolicy()


def redact_text(text: str, *, policy: RedactionPolicy = DEFAULT_POLICY) -> str:
    """Scrub credential-shaped values from *text* using *policy*."""
    return policy.redact_text(text)


def redact_value(
    value: Any, key: str | None = None, *, policy: RedactionPolicy = DEFAULT_POLICY
) -> Any:
    """Scrub *value* recursively using *policy*."""
    return policy.redact_value(value, key)


class RedactionFilter(logging.Filter):
    """Redact secret-shaped content from a record at the source.

    Redacts argument values, ``exc_text`` and caller extras in place. The
    record is rendered once with the (already redacted) arguments; when
    redaction changes that text the message is collapsed to a literal so even
    a plain-text formatter cannot leak a secret that only appears after
    ``%s``-formatting. A JSON formatter additionally redacts on format.
    """

    def __init__(self, name: str = "", *, policy: RedactionPolicy = DEFAULT_POLICY) -> None:
        super().__init__(name)
        self._policy = policy

    def filter(self, record: logging.LogRecord) -> bool:
        if self._policy.is_exempt(record):
            return True
        policy = self._policy
        if isinstance(record.args, tuple):
            record.args = tuple(policy.redact_value(arg) for arg in record.args)
        elif isinstance(record.args, Mapping):
            record.args = {
                str(key): policy.redact_value(value, str(key)) for key, value in record.args.items()
            }
        if record.exc_text:
            record.exc_text = policy.redact_text(record.exc_text)
        rendered = record.getMessage()
        redacted_message = policy.redact_text(rendered)
        if redacted_message != rendered:
            record.msg = redacted_message
            record.args = None
        for key, value in list(record.__dict__.items()):
            if key == "request_id" or key in RESERVED or key.startswith("_"):
                continue
            record.__dict__[key] = policy.redact_value(value, key)
        return True
