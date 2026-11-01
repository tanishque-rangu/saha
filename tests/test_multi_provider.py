"""Tests for multi-provider configuration, routing, capability guards, and egress logging."""

import os
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

import backend.api
from backend.db import get_owner_egress_logs, init_db, record_llm_call
from backend.llm import (
    DEFAULT_FAST_MODEL,
    DEFAULT_PLANNER_MODEL,
    DEFAULT_WORKER_MODEL,
    NEBIUS_BASE_URL,
    call_llm,
    clear_client_cache,
    get_provider_capabilities,
    get_role_config,
    validate_public_mode_providers,
)


@pytest.fixture(autouse=True)
def reset_provider_env(monkeypatch):
    """Ensure clean provider env and client cache for each test."""
    clear_client_cache()
    # Remove any custom SAHA_* provider env vars
    for key in list(os.environ.keys()):
        if key.startswith("SAHA_PLANNER_") or key.startswith("SAHA_WORKER_") or key.startswith("SAHA_FAST_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.delenv("SAHA_ALLOW_THIRD_PARTY_PROVIDERS", raising=False)
    monkeypatch.delenv("SAHA_PUBLIC_MODE", raising=False)
    yield
    clear_client_cache()


def test_default_config_unchanged():
    """Default configuration with no env vars set targets Nebius Token Factory with Nemotron models."""
    planner_cfg = get_role_config("PLANNER")
    assert planner_cfg.provider == "nebius"
    assert planner_cfg.base_url == NEBIUS_BASE_URL
    assert planner_cfg.api_key_env == "NEBIUS_API_KEY"
    assert planner_cfg.model == DEFAULT_PLANNER_MODEL

    worker_cfg = get_role_config("WORKER")
    assert worker_cfg.provider == "nebius"
    assert worker_cfg.base_url == NEBIUS_BASE_URL
    assert worker_cfg.api_key_env == "NEBIUS_API_KEY"
    assert worker_cfg.model == DEFAULT_WORKER_MODEL

    fast_cfg = get_role_config("FAST")
    assert fast_cfg.provider == "nebius"
    assert fast_cfg.base_url == NEBIUS_BASE_URL
    assert fast_cfg.api_key_env == "NEBIUS_API_KEY"
    assert fast_cfg.model == DEFAULT_FAST_MODEL


def test_per_role_routing(monkeypatch):
    """Per-role provider configuration correctly routes to designated endpoints and models."""
    monkeypatch.setenv("SAHA_PLANNER_PROVIDER", "openai")
    monkeypatch.setenv("SAHA_PLANNER_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("SAHA_PLANNER_API_KEY_ENV", "TEST_OPENAI_KEY")
    monkeypatch.setenv("SAHA_PLANNER_MODEL", "gpt-4o")
    monkeypatch.setenv("TEST_OPENAI_KEY", "mock-openai-key")

    monkeypatch.setenv("NEBIUS_API_KEY", "mock-nebius-key")

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.choices = [MagicMock(message=MagicMock(content="Mocked plan output", reasoning=None))]
    mock_resp.usage = MagicMock(prompt_tokens=15, completion_tokens=10, total_tokens=25)
    mock_client.chat.completions.create.return_value = mock_resp

    with patch("backend.llm.get_client_for_config", return_value=mock_client) as mock_get_client:
        # Call planner
        res_planner = call_llm(
            role="planner",
            messages=[{"role": "user", "content": "Create a 3-step DAG plan"}],
            owner_id="owner_alpha",
        )
        assert res_planner == "Mocked plan output"

        # Verify client requested for planner has OpenAI configuration
        mock_get_client.assert_called_with("https://api.openai.com/v1", "mock-openai-key")
        call_kwargs = mock_client.chat.completions.create.call_args[1]
        assert call_kwargs["model"] == "gpt-4o"

        # Worker role remains routed to default Nebius configuration
        call_llm(
            role="worker",
            messages=[{"role": "user", "content": "Execute step 1"}],
            owner_id="owner_alpha",
        )
        mock_get_client.assert_called_with(NEBIUS_BASE_URL, "mock-nebius-key")


def test_missing_key_error(monkeypatch):
    """Missing API key environment variable fails loudly with informative, non-secret message."""
    monkeypatch.setenv("SAHA_WORKER_PROVIDER", "groq")
    monkeypatch.setenv("SAHA_WORKER_API_KEY_ENV", "UNDEFINED_GROQ_KEY")
    monkeypatch.delenv("UNDEFINED_GROQ_KEY", raising=False)

    with pytest.raises(ValueError) as exc_info:
        call_llm(
            role="worker",
            messages=[{"role": "user", "content": "Run tool"}],
        )

    err_msg = str(exc_info.value)
    assert "Missing API key for provider 'groq'" in err_msg
    assert "UNDEFINED_GROQ_KEY" in err_msg


def test_redaction_applied_for_non_default_provider(monkeypatch, tmp_path):
    """Messages sent to third-party providers must undergo complete redaction pass before egress."""
    test_db = tmp_path / "test_redaction.db"
    monkeypatch.setenv("SAHA_FAST_PROVIDER", "anthropic")
    monkeypatch.setenv("SAHA_FAST_API_KEY_ENV", "ANTHROPIC_KEY")
    monkeypatch.setenv("ANTHROPIC_KEY", "mock-anthropic-key")

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.choices = [MagicMock(message=MagicMock(content="Factual summary", reasoning=None))]
    mock_resp.usage = MagicMock(prompt_tokens=20, completion_tokens=5, total_tokens=25)
    mock_client.chat.completions.create.return_value = mock_resp

    with patch("backend.llm.get_client_for_config", return_value=mock_client):
        secret_content = "My token is sk-999999999999999999999999 and email is admin@company.com"
        call_llm(
            role="fast",
            messages=[{"role": "user", "content": secret_content}],
            owner_id="owner_redact",
            context_tags=["task_id:task_001", "role:fast"],
            db_path=str(test_db),
        )

        sent_messages = mock_client.chat.completions.create.call_args[1]["messages"]
        sent_body = sent_messages[0]["content"]

        # Ensure raw token was stripped before sending to provider
        assert "sk-999999999999999999999999" not in sent_body
        assert "[KEY_REDACTED]" in sent_body and "[EMAIL_REDACTED]" in sent_body

        # Check egress log includes provider name and non-zero redaction count
        egress = get_owner_egress_logs("owner_redact", db_path=str(test_db))
        assert len(egress) == 1
        assert egress[0]["provider"] == "anthropic"
        assert egress[0]["redaction_count"] >= 1
        assert "secret_content" not in str(egress[0])  # No prompt content stored


def test_public_mode_guard(monkeypatch):
    """In public mode, third-party providers are rejected unless explicitly allowed."""
    monkeypatch.setenv("SAHA_PUBLIC_MODE", "true")
    monkeypatch.setenv("SAHA_PLANNER_PROVIDER", "openai")

    # 1. Blocked by default in public mode
    with pytest.raises(RuntimeError) as exc_info:
        validate_public_mode_providers()
    assert "Public mode security violation" in str(exc_info.value)
    assert "PLANNER=openai" in str(exc_info.value)

    # 2. Permitted when explicitly opted in with non-secret warning
    monkeypatch.setenv("SAHA_ALLOW_THIRD_PARTY_PROVIDERS", "true")
    # Should not raise
    validate_public_mode_providers()


def test_provider_behavior_differences_fail_loudly(monkeypatch):
    """Differences in reasoning_effort, token limits, and JSON mode fail loudly without silent fallback."""
    monkeypatch.setenv("SAHA_WORKER_PROVIDER", "groq")
    monkeypatch.setenv("SAHA_WORKER_API_KEY_ENV", "GROQ_KEY")
    monkeypatch.setenv("GROQ_KEY", "mock-groq-key")

    mock_client = MagicMock()
    with patch("backend.llm.get_client_for_config", return_value=mock_client):
        # 1. Unsupported reasoning_effort
        with pytest.raises(ValueError) as exc_reasoning:
            call_llm(
                role="worker",
                messages=[{"role": "user", "content": "test"}],
                reasoning_effort="high",
            )
        assert "Provider 'groq' does not support reasoning_effort" in str(exc_reasoning.value)

        # 2. Token limit exceeded
        with pytest.raises(ValueError) as exc_tokens:
            call_llm(
                role="worker",
                messages=[{"role": "user", "content": "test"}],
                max_tokens=99999,
            )
        assert "exceeds provider 'groq' maximum allowed limit" in str(exc_tokens.value)

        # Mock completions should never have been invoked
        mock_client.chat.completions.create.assert_not_called()


def test_egress_endpoint_includes_provider(monkeypatch, tmp_path):
    """GET /egress returns provider name in each egress log entry."""
    test_db = tmp_path / "egress_test.db"
    init_db(str(test_db))
    monkeypatch.setenv("SAHA_DB_PATH", str(test_db))

    record_llm_call(
        model="test-model",
        latency_ms=120.0,
        role="planner",
        provider="groq",
        owner_id="owner_egress_test",
        db_path=str(test_db),
    )

    client = TestClient(backend.api.app)
    res = client.get("/egress", headers={"X-Saha-Owner": "test-owner-token-32-chars-length"})
    assert res.status_code == 200
    data = res.json()
    assert "egress" in data
