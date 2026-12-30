# AGENTS.md

## Purpose

Quoin Web is the ecosystem's shared observability and error-envelope library
(distribution `quoin-web`, import package `quoin_web`). It consolidates
structured JSON logging, secret redaction, request-id correlation and RFC 9457
problem helpers into one package with an optional FastAPI adapter. This repo
stays standalone and never imports a host application.

## Repository layout

- `src/quoin_web/` -- the typed import package (`py.typed`):
  - `redaction.py` -- configurable redaction policy, rules, exemptions and
    `RedactionFilter`.
  - `request_id.py` -- request-id contextvar, validation/generation,
    `RequestIdFilter` and raw-ASGI `RequestIdMiddleware`.
  - `logging_config.py` -- `JsonFormatter`, `configure_logging`,
    `uvicorn_log_config`.
  - `problems.py` -- RFC 9457 payload/bytes/headers helpers, status maps,
    policy hooks and validation field-error flattening.
  - `fastapi.py` -- optional FastAPI adapter (imported only with the extra).
- `tests/` -- pytest suite: API/import-graph, redaction/security, raw-ASGI
  middleware, problem envelope and FastAPI adapter tests.
- `pyproject.toml` -- project metadata, uv build backend, optional `fastapi`
  extra, ruff/mypy/pytest and coverage configuration. `uv.lock` is committed
  and generated.
- `.github/workflows/ci.yml` -- reusable CI (also called by the publish gate).
- `.github/workflows/publish.yml` -- tag-gated Trusted Publishing to PyPI.

## Commands

- Lock: `uv lock` (offline when needed: `uv lock --offline`)
- Install locked: `uv sync --frozen`
- Tests with branch coverage (floor 95%): `uv run pytest`
- Lint: `uv run ruff check .`
- Format check: `uv run ruff format --check .` (write: `uv run ruff format .`)
- Type check (strict): `uv run mypy`
- Build: `uv build` (inspect `dist/` for forbidden files)
- Everything before a commit: `uv lock --check`, `uv sync --frozen`,
  `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy`,
  `uv run pytest`, `uv build`

## Conventions

- `requires-python >= 3.14`. The core package has zero runtime dependencies
  (standard library only); the only optional extra is `fastapi`. Importing
  `quoin_web` must never import FastAPI, Starlette, Pydantic, any host or any
  other web framework. Only `quoin_web.fastapi` may import FastAPI.
- No environment reads, no global logging configuration at import time and no
  default secret. Services, versions, catalogs, type prefixes, status maps and
  validation location policies are explicit arguments; no application error
  codes are hard-coded in this package.
- Redaction is fail-closed: the default policy has no exemptions and redacts
  credential-shaped values in messages, JSON/quoted keys, header-style values,
  bytes/exceptions/unknown objects, extras, arguments, exception/stack text
  and nested mappings. Exemptions are exact, explicit `LogExemption` values
  supplied by the host, never wildcard or implicit; they protect only the
  token field (including template arguments) and never exempt arguments,
  exception text or extras. URL userinfo follows RFC 3986 authority
  boundaries (reserved password characters must be percent-encoded; truncated
  hostless URLs still redact the userinfo).
- Request ids are bounded, ASCII, printable, whitespace-free and validated
  before they reach headers, logs or state; an invalid generator raises instead
  of emitting an unsafe id. Middleware resets contextvars in `finally`,
  replaces downstream duplicate headers and re-raises downstream exceptions.
- Problem details never echo submitted input or exception text: validation
  details use a strict allowlist of static built-in Pydantic codes with
  `default_detail` for parsing/union/custom validator/error types (or an
  injected transform); field paths default-mask `extra_forbidden` keys with
  `extra_field_placeholder` (`<extra>`) and non-identifier map-key segments
  with `unknown_key_placeholder` (`<key>`). Identifier-like map keys and
  hyphenated schema aliases are preserved by default, so hosts needing a
  strict field allowlist configure `identifier_field_pattern` or
  `field_transform`. `AppError` 5xx responses default to catalog/safe detail
  (explicit `client_safe=True` opt-in required), and headers are validated for
  RFC 9110 names and control-free values. The core middleware 500 response
  omits the raw path. `AppError` catalog resolution is injectable; the
  unhandled-500 log line records only the route template and exception class.
- Tests are behavioral and meaningful: every new branch gets a test, not just
  a coverage hit. Security tests plant secrets and assert they never appear in
  emitted log lines or error responses.
- `uv.lock` is generated: change dependency ranges in `pyproject.toml`, then
  re-lock; never hand-edit it. `.env` files and secrets are never committed.
- Cross-app behavior follows the ecosystem hub's `docs/principles.md`
  (ADR 0011): standalone first, integrate only at the edge over a public
  contract, and record the edge in the hub's `repos.yaml`.
- Distribution follows ADR 0012: public PyPI via Trusted Publishing only, tag
  `quoin-web-v<version>` gated on `pyproject.toml`, protected
  `pypi-quoin-web` environment, no long-lived tokens.
