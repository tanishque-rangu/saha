"""Tests for multi-provider configuration, routing, capability guards, error sanitization, and egress logging."""

import os
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from openai import APIError

import backend.api
from backend.db import get_owner_egress_logs, hash_owner_token, init_db, record_llm_call
from backend.llm import (
    DEFAULT_FAST_MODEL,
    DEFAULT_PLANNER_MODEL,
    DEFAULT_WORKER_MODEL,
    NEBIUS_BASE_URL,
    call_llm,
    clear_client_cache,
    get_provider_capabilities,
    get_role_config,
    sanitize_error_string,
    validate_public_mode_providers,
)


@pytest.fixture(autouse=True)
def reset_provider_env(monkeypatch):
    """Ensure clean provider env and client cache for each test."""
    clear_client_cache()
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
    monkeypatch.setenv("SAHA_PLANNER_MODEL", "custom-planner-model")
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

        mock_get_client.assert_called_with("https://api.openai.com/v1", "mock-openai-key")
        call_kwargs = mock_client.chat.completions.create.call_args[1]
        assert call_kwargs["model"] == "custom-planner-model"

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


def test_generic_apierror_passes_telemetry_and_sanitizes_error(monkeypatch, tmp_path):
    """Generic APIError branch passes owner_id, context tags and character counts to record_llm_call and sanitizes error."""
    test_db = tmp_path / "test_apierror.db"
    init_db(str(test_db))
    monkeypatch.setenv("SAHA_PLANNER_PROVIDER", "custom_provider")
    monkeypatch.setenv("SAHA_PLANNER_API_KEY_ENV", "CUSTOM_KEY")
    monkeypatch.setenv("CUSTOM_KEY", "mock-key")

    mock_client = MagicMock()
    # Simulate APIError reflecting message content and a long string
    long_msg = "Upstream provider error: failed to process request payload with 'content': 'sensitive user secret' " + ("x" * 300)
    mock_client.chat.completions.create.side_effect = APIError(
        message=long_msg,
        request=MagicMock(),
        body=None,
    )

    with patch("backend.llm.get_client_for_config", return_value=mock_client):
        with pytest.raises(APIError):
            call_llm(
                role="planner",
                messages=[{"role": "user", "content": "Sensitive query"}],
                owner_id="owner_err_123",
                context_tags=["task_id:task_err_test", "role:planner"],
                db_path=str(test_db),
            )

    # Verify egress telemetry in SQLite has owner_id, context tags, and sanitized/truncated error
    logs = get_owner_egress_logs("owner_err_123", db_path=str(test_db))
    assert len(logs) == 1
    record = logs[0]
    assert record["owner_id"] == "owner_err_123"
    assert record["provider"] == "custom_provider"
    assert "task_id:task_err_test" in record["context_tags"]
    assert record["input_chars"] > 0
    assert record["status"] == "error"
    # Ensure error is sanitized and truncated to at most 200 chars
    assert len(record["error"]) <= 200
    assert "sensitive user secret" not in record["error"]
    assert "[REDACTED]" in record["error"]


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
    """Differences in reasoning_effort and token limits fail loudly without silent fallback."""
    monkeypatch.setenv("SAHA_WORKER_PROVIDER", "groq")
    monkeypatch.setenv("SAHA_WORKER_API_KEY_ENV", "GROQ_KEY")
    monkeypatch.setenv("GROQ_KEY", "mock-groq-key")
    # Set explicit token limit override
    monkeypatch.setenv("SAHA_WORKER_MAX_TOKENS_LIMIT", "2048")

    mock_client = MagicMock()
    with patch("backend.llm.get_client_for_config", return_value=mock_client):
        # 1. Unsupported reasoning_effort
        with pytest.raises(ValueError) as exc_reasoning:
            call_llm(
                role="worker",
                messages=[{"role": "user", "content": "test"}],
                max_tokens=1000,
                reasoning_effort="high",
            )
        assert "Provider 'groq' does not support reasoning_effort" in str(exc_reasoning.value)

        # 2. Token limit exceeded against explicit role limit
        with pytest.raises(ValueError) as exc_tokens:
            call_llm(
                role="worker",
                messages=[{"role": "user", "content": "test"}],
                max_tokens=4096,
            )
        assert "exceeds maximum allowed limit of 2048" in str(exc_tokens.value)

        # Mock completions should never have been invoked
        mock_client.chat.completions.create.assert_not_called()


def test_egress_endpoint_includes_provider(monkeypatch, tmp_path):
    """GET /egress uses one owner token, records call for hashed id through real call_llm, and returns provider without content."""
    test_db = tmp_path / "egress_test.db"
    init_db(str(test_db))
    monkeypatch.setenv("SAHA_DB_PATH", str(test_db))

    raw_owner_token = "saha-owner-token-for-egress-test-1234567890"
    owner_id = hash_owner_token(raw_owner_token)

    monkeypatch.setenv("SAHA_PLANNER_PROVIDER", "custom_proxy")
    monkeypatch.setenv("SAHA_PLANNER_API_KEY_ENV", "CUSTOM_PROXY_KEY")
    monkeypatch.setenv("CUSTOM_PROXY_KEY", "mock-proxy-key")

    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.choices = [MagicMock(message=MagicMock(content="DAG execution completed successfully", reasoning=None))]
    mock_resp.usage = MagicMock(prompt_tokens=45, completion_tokens=12, total_tokens=57)
    mock_client.chat.completions.create.return_value = mock_resp

    sensitive_prompt = "Schedule recurring backup job for owner private workspace"

    # Execute a real call_llm call with the mocked client
    with patch("backend.llm.get_client_for_config", return_value=mock_client):
        call_llm(
            role="planner",
            messages=[{"role": "user", "content": sensitive_prompt}],
            owner_id=owner_id,
            context_tags=["task_id:task_real_egress", "role:planner"],
            db_path=str(test_db),
        )

    # Query GET /egress via FastAPI TestClient
    client = TestClient(backend.api.app)
    res = client.get("/egress", headers={"X-Saha-Owner": raw_owner_token})
    assert res.status_code == 200
    data = res.json()

    assert data["owner_id"] == owner_id
    assert len(data["egress"]) >= 1

    entry = data["egress"][0]
    assert entry["provider"] == "custom_proxy"
    assert entry["role"] == "planner"
    assert entry["input_chars"] > 0
    assert "task_id:task_real_egress" in entry["context_tags"]

    # Strict check: NEVER return prompt or response content
    assert sensitive_prompt not in res.text
    assert "DAG execution completed" not in res.text
    assert "content" not in entry
    assert "prompt" not in entry
    assert "response" not in entry
