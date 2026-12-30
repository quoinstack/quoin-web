# quoin-web

Shared logging, secret redaction, request-id correlation and RFC 9457
(`application/problem+json`) problem-envelope primitives for the Quoin
ecosystem's Python applications, plus an optional FastAPI adapter. The core
package is standard library only; web framework types are isolated in
`quoin_web.fastapi` behind the optional `fastapi` extra. Hosts keep their own
service identity, error catalogs, application error codes, status maps,
redaction exemptions and OpenAPI descriptions.

## Status

Distribution: [quoin-web on PyPI](https://pypi.org/project/quoin-web/).
Release history: [CHANGELOG.md](CHANGELOG.md). Releases are cut from the
`quoin-web-v<version>` tag and published by Trusted Publishing from the
protected `pypi-quoin-web` environment (ADR 0012); this README makes no claim
about a current release version.

## Installation

Requires Python >= 3.14. The core package has zero runtime dependencies
(standard library only) and is typed (`py.typed`).

```sh
uv add quoin-web
# or
pip install quoin-web
```

The optional FastAPI adapter needs the `fastapi` extra:

```sh
uv add "quoin-web[fastapi]"
# or
pip install "quoin-web[fastapi]"
```

Host projects exact-pin the release they consume. To work from a checkout,
lock and install the development environment with `uv sync --frozen` (see
`AGENTS.md` for the authoritative command list).

## Logging, redaction and request ids

```python
from quoin_web import (
    JsonFormatter,
    LogExemption,
    RedactionPolicy,
    RequestIdMiddleware,
    configure_logging,
)

# The host owns service identity and any intentional bootstrap exemption.
policy = RedactionPolicy(
    placeholder="[REDACTED]",
    exemptions=(
        LogExemption(
            logger_name="myapp.setup",
            message_template="setup_token=%s",
        ),
    ),
)
configure_logging("INFO", service="myapp", version="1.2.3", policy=policy)

# `app` is the host's raw ASGI application.
app = RequestIdMiddleware(app)
```

Every JSON line carries `timestamp` (RFC 3339 UTC), `level`, `logger`,
`service`, `version` and `message`, plus `request_id` only while one is bound,
`exception`/`stack` when present and redacted caller `extra=` fields. Extras
can never overwrite the core vocabulary fields. `JsonFormatter` redacts
rendered messages, exception and stack text, and `RedactionFilter` redacts
arguments, `exc_text` and extras at the source; both use the same
`RedactionPolicy`.

### Redaction policy

`RedactionPolicy` defaults are fail-closed:

- URL userinfo (`scheme://user:password@host`), `Bearer` tokens, sensitive
  `key=value` / `key: value` pairs (unquoted or quoted JSON/Python-dict keys,
  with or without whitespace), credential-looking or overly long quoted
  literals and header-style values (`Authorization`, `Cookie`,
  `Proxy-Authorization`, `X-API-Key`; including `Token`, `Digest`,
  `Negotiate`/`NTLM` multi-word values) are replaced with the placeholder.
  Userinfo handling follows RFC 3986 authority boundaries: a raw `@` inside a
  password is redacted up to the last `@` before the authority delimiter or
  end (including truncated/hostless URLs such as `scheme://user:secret@`),
  while raw `/`, `?` or `#` end the authority, so passwords containing those
  characters must be percent-encoded (`%2F`, `%3F`, `%23`). Every quoted
  literal is consumed and non-sensitive identifier-like keys are preserved
  while their values are redacted.
- Sets/frozensets in log extras are redacted recursively and stringified by
  the JSON formatter's fallback callback so serialization stays safe without
  recursion.
- Mapping keys that name credentials (tokens, secrets, passwords, credentials,
  authorization, API keys, cookies, sessions, CSRF, master keys, database
  URLs, private keys) hide the whole value wholesale; nested mappings, lists,
  tuples and sets keep their container types while values are scrubbed.
  Bytes, exceptions and unknown objects are converted to redacted text, and
  the JSON formatter's `default` callback also redacts any unhandled object.
- There are **no default exemptions**. A host that intentionally logs a
  one-time bootstrap token must add an exact `LogExemption` matching that
  logger and message template/prefix. An exemption protects only the token
  field: message remainder, arguments (including credential text appended to
  a template argument), exception/stack text and extras remain redacted.
  `RedactionFilter` also formats and redacts fresh `exc_info` and
  `stack_info` before a plain formatter can emit them.
- Extend with `RedactionRule(pattern, replacement)` where `{placeholder}`
  expands to the policy placeholder and replacement text is literal (backslash
  sequences/group references are not interpreted), `extra_sensitive_keys=("my_secret_name",)`,
  or override `sensitive_key_pattern` and `placeholder` (validated as
  non-empty printable text).

### Request-id correlation

`valid_request_id` accepts a bounded ASCII token (default max length 128, no
whitespace/control characters, configurable regex `pattern` or callable
`validator` hook; either hook can only tighten the base safety guard).
`normalize_request_id` echoes a valid trimmed inbound id or calls the
`generator` hook (a fresh UUID by default); a generator that returns an invalid
id raises `ValueError`.

`RequestIdMiddleware` is raw ASGI (no Starlette/FastAPI types). It binds the id
in `request_id_var` and `scope["state"]["request_id"]` for the request,
replaces any downstream `x-request-id` header with exactly one value, resets
the contextvar in `finally`, and handles HTTP and WebSocket scopes (lifespan
passes through). Header names must be RFC 9110 tokens. If an exception escapes
before the HTTP response starts, the configurable `error_responder` hook
produces the 500 problem response (with the request id header/body) and the
exception is still re-raised. The default 500 response deliberately omits the
raw request path from `instance` (paths can carry capability tokens); a custom
responder can supply a redacted path. `RequestIdFilter` stamps bound ids onto
log records and removes spoofed caller extras.

## Problem envelope

```python
from quoin_web import (
    ErrorSpec,
    ProblemPolicy,
    build_problem_response,
    flatten_field_errors,
    problem_payload,
)

policy = ProblemPolicy(
    type_uri=lambda code: f"urn:example:problem:{code}",
    title_overrides={422: "Validation error"},
    code_overrides={429: "rate_limited"},
    path_redactor=lambda path: path,  # host-owned path policy hook
    request_id_provider=None,  # default reads request_id_var
)
payload = problem_payload(
    status=422,
    detail="Request validation failed.",
    code="validation_error",
    instance="/api/items",
    errors=flatten_field_errors(
        [{"loc": ("body", "name"), "type": "missing", "msg": "Field required"}]
    ),
    policy=policy,
)
response = build_problem_response(
    status=422,
    detail="Request validation failed.",
    code="validation_error",
    instance="/api/items",
    errors=payload.get("errors"),
    policy=policy,
)
```

The envelope carries RFC 9457 members `type`, `title`, `status`, optional
`detail` and optional `instance`, plus the ecosystem extensions `code`,
optional `request_id` and optional `errors` (`{field, code, detail}`). Helpers:

- `problem_payload`, `problem_bytes`, `problem_headers` and
  `build_problem_response` / `ProblemResponse` for JSON responses and raw-ASGI
  middlewares.
- `status_title` (`title_for_status`) and `status_code`
  (`error_code_for_status`) with default HTTP status phrases and a generic
  status-code map, overridable per `ProblemPolicy`.
- `flatten_field_errors`, `flatten_validation_error`, `flatten_fields`,
  `validation_detail`, `LocationPolicy` and `FieldError` for validation
  flattening. Validation `detail` never echoes submitted input: by default only
  a strict allowlist of static built-in Pydantic validation codes keeps its
  credential-redacted message; parsing/union codes that can interpolate input
  (`union_tag_invalid`, `uuid_parsing`, `int_parsing`, `json_invalid`,
  `url_parsing`, ...), custom-validator codes (`value_error`,
  `assertion_error`) and `PydanticCustomError`/custom types use
  `default_detail`. `LocationPolicy.detail_transform` can override the detail
  policy (its output is still redacted). Field paths preserve identifier-like
  schema field segments and numeric list indexes; `extra_forbidden` keys are
  replaced with `extra_field_placeholder` (default `<extra>`) and
  non-identifier map-key segments with `unknown_key_placeholder` (default
  `<key>`). Field paths are not a blanket input-echo guarantee for
  identifier-like map keys or hyphenated schema aliases; configure
  `identifier_field_pattern` or `field_transform` for a host schema
  allowlist/redaction.
- `ErrorSpec` describes catalog entries; no application codes live in this
  package. Header names/values supplied to `problem_headers` /
  `build_problem_response` are validated as RFC 9110 tokens and control-free
  values.

## Optional FastAPI adapter

Install the `fastapi` extra, then inject the host's own catalog and policy:

```python
from fastapi import FastAPI

from quoin_web import ErrorSpec, LocationPolicy
from quoin_web.fastapi import (
    AppError,
    FastAPIProblemConfig,
    app_error,
    error_responses,
    register_exception_handlers,
)

CATALOG = {
    "widget_conflict": ErrorSpec(409, "Widget conflict", "The widget is busy."),
    "validation_error": ErrorSpec(422, "Validation error", "Request validation failed."),
    "internal_error": ErrorSpec(500, "Internal server error", "Unexpected error."),
}
config = FastAPIProblemConfig(
    catalog=CATALOG,
    type_prefix="urn:example:problem:",
    status_titles={422: "Validation error"},
    validation_location_policy=LocationPolicy(fallback_field="body"),
    headers={"Cache-Control": "no-store"},
)
app = FastAPI()
register_exception_handlers(app, config=config)


@app.get("/widgets", responses=error_responses(404, 409, 422, config=config))
def widgets() -> list[str]:
    raise app_error("widget_conflict", "The widget is busy.", catalog=CATALOG)
```

`AppError` accepts an explicit code/message/status plus optional title,
`fields` (mapping flattened to field errors), `errors` (`FieldError` or
mappings), headers, `field_code` and `client_safe`. For statuses at or above
500 the handler ignores the exception message and field errors by default,
answering with the catalog description or the configured safe internal detail;
pass `client_safe=True` only when a 5xx message/field payload is explicitly
safe to show. `FastAPIProblemConfig.validation_detail_transform` overrides the
default validation-detail policy. `app_error(...)` builds from a catalog so
status/title cannot drift; unknown codes raise `KeyError` and a catalog code
with no fixed status raises `ValueError`. `register_exception_handlers` maps
`AppError`, Starlette/FastAPI `HTTPException`, `RequestValidationError` and
unhandled exceptions to the one problem envelope. Configured/exception headers
are validated against injection before the response is built. Unhandled
failures log only the matched route template and exception class; the fixed
500 body never contains exception text. `error_responses` builds OpenAPI
response docs with `ProblemDetail`/`ProblemFieldError` schemas and derives
statuses from the injected catalog when no explicit statuses are passed.

## Configuration

None from the environment: all identity, policy, catalog, status-map,
location, header and request-id settings are explicit arguments. There is no
global state beyond logging/contextvar registration helpers, no default secret
and no import-time logging configuration. The core import graph never pulls in
FastAPI, Starlette, Pydantic, SQLAlchemy or a host application.

## Links

- PyPI: <https://pypi.org/project/quoin-web/>
- Source, issues and releases: <https://github.com/quoinstack/quoin-web>
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- License: [LICENSE](LICENSE) (MIT)

## Layout

- `src/quoin_web/` -- the typed import package (`py.typed`).
  - `redaction.py` -- `RedactionPolicy`, `RedactionRule`, `LogExemption`,
    `RedactionFilter`, `DEFAULT_POLICY`, `redact_text`, `redact_value`.
  - `request_id.py` -- `request_id_var`, `RequestIdFilter`,
    `RequestIdMiddleware`, validation/generation helpers and ASGI type aliases.
  - `logging_config.py` -- `JsonFormatter`, `configure_logging`,
    `uvicorn_log_config`, `CORE_KEYS`, `MANAGED_LOGGERS`.
  - `problems.py` -- RFC 9457 envelope helpers, `ProblemPolicy`,
    `LocationPolicy`, `ErrorSpec`, `FieldError`, `ProblemResponse`.
  - `fastapi.py` -- optional `AppError`, config, handlers, response helper and
    `error_responses` OpenAPI builder.
- `tests/` -- API/import-graph, redaction/security, raw-ASGI middleware,
  logging, problem envelope and FastAPI adapter tests.
- `.github/workflows/` -- CI and the tag-gated Trusted Publishing workflow.

## Ecosystem integration

Optional and additive. Hosts consume a published release as an exact pin and
adopt it one host at a time; nothing here imports a host or hard-codes a host
error catalog. The core stays framework-free while FastAPI hosts opt into the
adapter extra.

## Verification

The checks CI runs (see `AGENTS.md` for the authoritative commands):
`uv lock --check`, `uv sync --frozen`, `ruff check`, `ruff format --check`,
`mypy` (strict), `pytest` with branch coverage at or above 95%, and
`uv build --no-sources` plus a wheel/sdist content inspection.

## License

MIT -- see [LICENSE](LICENSE).
