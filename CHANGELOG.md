# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-30

### Added

- Structured JSON logging helpers: `JsonFormatter` (fleet field set, RFC 3339
  UTC timestamps, core-key protection, exception/stack capture),
  `configure_logging` (idempotent handler installation, dynamic stdout/stderr,
  managed/noisy logger levels), `uvicorn_log_config` and `CORE_KEYS`.
- Configurable secret redaction: `RedactionPolicy` with safe credential-shape
  defaults, custom placeholder, extra regex rules, extra sensitive key names,
  explicit scoped `LogExemption`s, recursive `redact_value`, `redact_text` and
  the source-level `RedactionFilter`.
- Request-id correlation: `request_id_var`, `RequestIdFilter`,
  `valid_request_id`, `normalize_request_id`, `bounded_request_id` and
  raw-ASGI `RequestIdMiddleware` with injectable validation/generation hooks
  and a configurable 500 responder hook.
- RFC 9457 problem envelope core: `problem_payload`, `problem_bytes`,
  `problem_headers`, `build_problem_response`, `ProblemResponse`,
  `ProblemPolicy`, status title/code helpers, `ErrorSpec`, `FieldError`,
  `LocationPolicy` and validation field-error flattening helpers.
- Optional `quoin_web.fastapi` adapter behind the `fastapi` extra:
  `AppError`, `app_error`, `FastAPIProblemConfig`, exception-handler
  registration, `problem_response`, documented `ProblemDetail` /
  `ProblemFieldError` models and the injectable `error_responses` OpenAPI
  builder.

### Fixed

- Redaction now converts bytes, exceptions and unknown/custom objects to
  redacted text (including the JSON formatter's fallback `default` callable)
  instead of relying on `str` after redaction.
- Redacts quoted JSON/Python-dict keys, optional whitespace around colons and
  adjacent sensitive quoted values.
- Redacts whole header-style values for Authorization/Cookie-style keys,
  including `Token`, `Digest`, `Negotiate` and `NTLM` multi-word values.
- `LogExemption` protects only the exempted token field/message and still
  redacts message remainder, arguments, exception text and extras.
- Validation field details now default to a safe contract: custom
  `value_error` messages become the default detail and other details are
  credential-redacted; configurable via `LocationPolicy.detail_transform` and
  `FastAPIProblemConfig.validation_detail_transform`.
- Core `RequestIdMiddleware` default 500 response omits raw `instance` paths
  so capability tokens in paths cannot leak.
- `RedactionRule` replacement is literal (no regex backslash/group
  interpretation); placeholder is validated as printable text.
- Custom `JsonFormatter.core_keys` extends `CORE_KEYS` and cannot re-enable
  overwriting service/version/timestamp/level/logger/message.
- Header names/values are validated (RFC 9110 token names, no CR/LF/control
  chars) in problem helpers, request-id middleware and FastAPI responses.
- FastAPI `AppError` with status >= 500 suppresses message/field/error detail
  by default, using catalog description or safe internal detail unless
  `client_safe=True` is explicitly set.
- Quoted/JSON redaction now consumes every quoted literal and distinguishes
  identifier-like keys in the callback, so non-sensitive JSON/dict keys still
  redact sensitive or overlong values and quoted credential phrases are
  scrubbed.
- `JsonFormatter` serializes redacted set/frozenset extras safely instead of
  recursing in the JSON fallback callback.
- Template `LogExemption` applies token-field extraction to the placeholder
  argument, redacting appended credential text.
- Validation detail safety covers all non-allowlisted validator/error codes
  (`assertion_error`, `PydanticCustomError`, custom types) with
  `default_detail`.
- `RedactionFilter` formats and redacts fresh `exc_info` and `stack_info` so
  plain formatters cannot leak traceback/stack secrets.
- URL userinfo redaction consumes a raw `@` inside the password up to the last
  `@` before the host; raw `/`, `?` and `#` follow RFC 3986 authority
  boundaries and require percent-encoding in passwords.
- Tightened `SAFE_VALIDATION_ERROR_CODES` to static built-in messages only:
  removed `union_tag_invalid`, `uuid_parsing` and parsing/coercion codes that
  can interpolate input; discriminated-union tags and invalid UUID characters
  now fall back to `default_detail`.
- `extra_forbidden` validation field paths replace the submitted extra key
  with `LocationPolicy.extra_field_placeholder` (default `<extra>`) and expose
  a `field_transform` hook for host-specific field path redaction.
- Truncated/hostless URL userinfo (`postgres://user:secret@`,
  `postgres://user:secret@/`, `postgres://user:secret@?x`) is now redacted.
- Field-path safe defaults now also replace non-identifier map-key validation
  location segments with `LocationPolicy.unknown_key_placeholder` (default
  `<key>`), alongside `extra_forbidden` keys; identifier-like map keys and
  hyphenated schema aliases remain configurable via
  `identifier_field_pattern`/`field_transform` and are covered by updated docs.
