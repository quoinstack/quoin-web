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
