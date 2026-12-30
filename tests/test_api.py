"""Public import surface and framework-free core import graph."""

from __future__ import annotations

import importlib
import subprocess
import sys
import tomllib
from pathlib import Path

import quoin_web

CORE_SUBMODULES = ("logging_config", "problems", "redaction", "request_id")


def test_version_matches_pyproject() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    assert quoin_web.__version__ == data["project"]["version"]


def test_all_declared_names_resolve() -> None:
    for name in quoin_web.__all__:
        assert hasattr(quoin_web, name), name


def test_submodules_import() -> None:
    for name in CORE_SUBMODULES:
        assert importlib.import_module(f"quoin_web.{name}") is not None


def test_star_import_exposes_the_public_surface() -> None:
    namespace: dict[str, object] = {}
    exec("from quoin_web import *", namespace)  # noqa: S102 - fixed literal
    assert "JsonFormatter" in namespace
    assert "RequestIdMiddleware" in namespace
    assert "problem_payload" in namespace
    assert "RedactionPolicy" in namespace


def test_core_import_pulls_in_no_web_framework() -> None:
    code = (
        "import sys, quoin_web, quoin_web.logging_config, quoin_web.problems, "
        "quoin_web.redaction, quoin_web.request_id\n"
        "banned = {'fastapi', 'starlette', 'pydantic', 'sqlalchemy'}\n"
        "loaded = banned & set(sys.modules)\n"
        "assert not loaded, loaded\n"
        "assert 'quoin_web.fastapi' not in sys.modules\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_fastapi_adapter_has_public_surface() -> None:
    module = importlib.import_module("quoin_web.fastapi")
    for name in module.__all__:
        assert hasattr(module, name), name
    assert "fastapi" in sys.modules
