"""Test configuration and global session-level fixtures."""

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from backend.db import init_db

@pytest.fixture(scope="session", autouse=True)
def isolated_test_session_env():
    """Autouse session fixture to ensure tests never touch the repo-root saha.db.

    Points SAHA_DB_PATH and SAHA_WORKSPACE_ROOT at a temporary directory
    for the duration of the test session.
    """
    temp_dir = tempfile.mkdtemp(prefix="saha_test_session_")
    temp_path = Path(temp_dir)
    test_db = temp_path / "saha_test.db"
    test_ws = temp_path / "workspace"
    test_ws.mkdir(parents=True, exist_ok=True)

    old_db = os.environ.get("SAHA_DB_PATH")
    old_ws = os.environ.get("SAHA_WORKSPACE_ROOT")
    old_mode = os.environ.get("SAHA_MODE")
    old_anon_dev = os.environ.get("SAHA_ALLOW_ANONYMOUS_DEV")

    os.environ["SAHA_DB_PATH"] = str(test_db)
    os.environ["SAHA_WORKSPACE_ROOT"] = str(test_ws)
    os.environ["SAHA_MODE"] = "dev"
    os.environ["SAHA_ALLOW_ANONYMOUS_DEV"] = "true" 

    # Initialize schema in isolated database
    init_db(str(test_db))

    yield {
        "root": temp_path,
        "db": test_db,
        "workspace": test_ws,
    }

    # Restore previous environment variables
    if old_db is not None:
        os.environ["SAHA_DB_PATH"] = old_db
    else:
        os.environ.pop("SAHA_DB_PATH", None)

    if old_ws is not None:
        os.environ["SAHA_WORKSPACE_ROOT"] = old_ws
    else:
        os.environ.pop("SAHA_WORKSPACE_ROOT", None)

    if old_mode is not None:
        os.environ["SAHA_MODE"] = old_mode
    else:
        os.environ.pop("SAHA_MODE", None)

    if old_anon_dev is not None:
        os.environ["SAHA_ALLOW_ANONYMOUS_DEV"] = old_anon_dev
    else:
        os.environ.pop("SAHA_ALLOW_ANONYMOUS_DEV", None)

    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture(autouse=True)
def guard_real_llm_calls(monkeypatch):
    """Ensure no tests make real network LLM calls unless explicitly allowed."""
    if os.environ.get("SAHA_ALLOW_REAL_LLM_TESTS") == "1":
        return

    from openai.resources.chat.completions import Completions

    def forbidden_create(*args, **kwargs):
        raise AssertionError(
            "Real network LLM call attempted in test without SAHA_ALLOW_REAL_LLM_TESTS=1. "
            "Mock the model call or create tasks/steps through the Ledger directly."
        )

    monkeypatch.setattr(Completions, "create", forbidden_create)
    try:
        from openai.resources.chat.completions import AsyncCompletions
        monkeypatch.setattr(AsyncCompletions, "create", forbidden_create)
    except ImportError:
        pass

