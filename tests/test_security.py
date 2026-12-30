"""Security regression tests: planted secrets never reach logs or responses."""

from __future__ import annotations

import io
import json
import logging
import sys

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from quoin_web import (
    JsonFormatter,
    LogExemption,
    ProblemPolicy,
    RedactionFilter,
    RedactionPolicy,
    RequestIdMiddleware,
    problem_payload,
)
from quoin_web.fastapi import (
    AppError,
    FastAPIProblemConfig,
    register_exception_handlers,
)

PLANTED_SECRETS = (
    "planted-password-1",
    "planted-bearer-2",
    "planted-url-3",
    "planted-token-4",
    "planted-extra-5",
    "planted-exception-6",
    "planted-stack-7",
)


def test_planted_secrets_never_appear_in_formatted_log_lines() -> None:
    formatter = JsonFormatter(service="myapp", version="1.0")
    logger = logging.getLogger("security.test")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(formatter)
    handler.addFilter(RedactionFilter())
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    try:
        logger.info("password=%s", PLANTED_SECRETS[0])
        logger.info("login failed with Bearer %s", PLANTED_SECRETS[1])
        logger.info("connect postgres://user:%s@db/app", PLANTED_SECRETS[2])
        logger.info("token=%s", PLANTED_SECRETS[3])
        logger.info("extra", extra={"api_key": PLANTED_SECRETS[4]})
        try:
            raise ValueError(f"failure password={PLANTED_SECRETS[5]}")
        except ValueError:
            logger.exception("caught")
        record = logging.LogRecord(
            "security.test",
            logging.INFO,
            __file__,
            1,
            "stack",
            (),
            None,
            sinfo=f"stack frame token={PLANTED_SECRETS[6]}",
        )
        logger.handle(record)
    finally:
        logger.handlers = []
        logger.propagate = True

    output = stream.getvalue()
    lines = [json.loads(line) for line in output.splitlines()]
    assert len(lines) == 7
    for secret in PLANTED_SECRETS:
        assert secret not in output, secret


def test_plain_formatter_still_gets_redacted_args_and_literal_messages() -> None:
    logger = logging.getLogger("security.plain")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.addFilter(RedactionFilter())
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    try:
        logger.info("password=%s", "planted-plain-1")
        logger.info("literal password=planted-plain-2")
    finally:
        logger.handlers = []
        logger.propagate = True
    output = stream.getvalue()
    assert "planted-plain-1" not in output
    assert "planted-plain-2" not in output
    assert "[REDACTED]" in output


def test_plain_formatter_redacts_exception_and_stack_text() -> None:
    logger = logging.getLogger("security.plain.exc")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler.addFilter(RedactionFilter())
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    try:
        try:
            raise ValueError("password=plain-exception-secret")
        except ValueError:
            logger.exception("boom")
        stack_record = logging.LogRecord(
            "security.plain.exc",
            logging.INFO,
            __file__,
            1,
            "with stack",
            (),
            None,
            sinfo="Stack frame token=plain-stack-secret",
        )
        logger.handle(stack_record)
    finally:
        logger.handlers = []
        logger.propagate = True
    output = stream.getvalue()
    assert "plain-exception-secret" not in output
    assert "plain-stack-secret" not in output
    assert "Traceback (most recent call last)" in output
    assert "password=[REDACTED]" in output
    assert "token=[REDACTED]" in output


def test_setup_token_exemption_is_scoped_to_configured_record_only() -> None:
    policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s"),)
    )
    formatter = JsonFormatter(service="myapp", version="1.0", policy=policy)

    def render(name: str, msg: str, args: tuple[object, ...]) -> str:
        record = logging.LogRecord(name, logging.INFO, __file__, 1, msg, args, None)
        return json.loads(formatter.format(record))["message"]

    assert render("app.setup", "setup_token=%s", ("boot-token",)) == "setup_token=boot-token"
    assert render("app.other", "setup_token=%s", ("boot-token",)) == "setup_token=[REDACTED]"
    assert (
        render("app.setup", "setup_token=%s other_token=%s", ("boot-token", "leaked"))
        == "setup_token=[REDACTED] other_token=[REDACTED]"
    )


def test_exemption_redacts_prefix_remainder_and_exception_extras() -> None:
    policy = RedactionPolicy(exemptions=(LogExemption("app.setup", message_prefix="setup_token="),))
    formatter = JsonFormatter(service="myapp", version="1.0", policy=policy)
    record = logging.LogRecord(
        "app.setup",
        logging.ERROR,
        __file__,
        1,
        "setup_token=%s password=leak",
        ("boot-token",),
        None,
    )
    record.api_key = "extra-secret"
    try:
        raise ValueError("password=exc-secret")
    except ValueError:
        record.exc_info = sys.exc_info()
    payload = json.loads(formatter.format(record))
    assert payload["message"] == "setup_token=boot-token password=[REDACTED]"
    assert payload["api_key"] == "[REDACTED]"
    assert "exc-secret" not in payload["exception"]
    assert "password=[REDACTED]" in payload["exception"]


def test_template_exemption_redacts_credential_text_appended_to_arg() -> None:
    policy = RedactionPolicy(
        exemptions=(LogExemption("app.setup", message_template="setup_token=%s"),)
    )
    formatter = JsonFormatter(service="myapp", version="1.0", policy=policy)
    record = logging.LogRecord(
        "app.setup",
        logging.INFO,
        __file__,
        1,
        "setup_token=%s",
        ("boot-token password=appended-leak",),
        None,
    )
    payload = json.loads(formatter.format(record))
    assert payload["message"] == "setup_token=boot-token password=[REDACTED]"


def test_request_id_headers_cannot_inject_response_headers() -> None:
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/ok")
    def ok() -> dict[str, str]:
        return {"status": "ok"}

    client = TestClient(RequestIdMiddleware(app))
    response = client.get("/ok", headers={"X-Request-ID": "bad id with spaces"})
    assert response.status_code == 200
    generated = response.headers["x-request-id"]
    assert "bad" not in generated
    assert generated.replace("-", "").isalnum()


def test_unhandled_exception_never_leaks_in_response_or_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "planted-unhandled-secret"
    app = FastAPI()
    register_exception_handlers(
        app,
        config=FastAPIProblemConfig(path_redactor=lambda _path: "/boom/[redacted]"),
    )

    @app.get("/boom/{value}")
    def boom(value: str) -> None:
        raise RuntimeError(f"failure with token={secret} path={value}")

    client = TestClient(RequestIdMiddleware(app), raise_server_exceptions=False)
    with caplog.at_level(logging.ERROR, logger="quoin_web.errors"):
        response = client.get(f"/boom/{secret}")
    assert response.status_code == 500
    assert secret not in response.text
    assert secret not in caplog.text
    assert "/boom/{value}" in caplog.text
    assert "RuntimeError" in caplog.text


def test_validation_errors_never_echo_submitted_secret_input() -> None:
    secret = "planted-validation-secret"

    app = FastAPI()
    register_exception_handlers(app)

    @app.post("/int")
    def expect_int(value: int) -> dict[str, int]:
        return {"value": value}

    client = TestClient(app)
    response = client.post("/int", json={"value": secret})
    assert response.status_code == 422
    assert secret not in response.text
    assert response.json()["errors"][0]["field"] == "value"


def test_problem_path_redactor_removes_capability_tokens() -> None:
    policy = ProblemPolicy(
        path_redactor=lambda path: "/webhook/[redacted]" if path.startswith("/webhook/") else path
    )
    payload = problem_payload(
        status=404,
        detail="Not Found",
        code="not_found",
        instance="/webhook/planted-capability-token",
        policy=policy,
    )
    assert payload["instance"] == "/webhook/[redacted]"
    assert "planted-capability-token" not in json.dumps(payload)


def test_fastapi_app_error_headers_merge_without_leaking_exception_message() -> None:
    app = FastAPI()
    config = FastAPIProblemConfig(headers={"Cache-Control": "no-store"})
    register_exception_handlers(app, config=config)

    @app.get("/conflict")
    def conflict() -> None:
        raise AppError("widget_conflict", "The widget is busy.", 409)

    client = TestClient(app)
    response = client.get("/conflict")
    assert response.status_code == 409
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["code"] == "widget_conflict"
    assert "Traceback" not in response.text


def test_redaction_filter_does_not_mutate_exempt_message_or_leak_other_secret() -> None:
    policy = RedactionPolicy(exemptions=(LogExemption("app.setup", message_prefix="setup_token="),))
    formatter = JsonFormatter(service="myapp", version="1.0", policy=policy)
    record = logging.LogRecord(
        "app.setup",
        logging.INFO,
        __file__,
        1,
        "setup_token=%s",
        ("boot-token",),
        None,
    )
    message = json.loads(formatter.format(record))["message"]
    assert message == "setup_token=boot-token"
