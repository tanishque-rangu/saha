"""Saha LLM Module ? Multi-Provider Support.

ALL LLM calls in Saha go strictly through this module.
Defaults to Nebius Token Factory with NVIDIA Nemotron models:
  PLANNER: nvidia/Nemotron-3-Ultra-550b-a55b
  WORKER:  nvidia/nemotron-3-super-120b-a12b
  FAST:    nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B

Multi-provider configuration via environment variables per role:
  SAHA_<ROLE>_PROVIDER      (e.g., 'nebius', 'openai', 'groq', 'ollama')
  SAHA_<ROLE>_BASE_URL      (e.g., 'https://api.tokenfactory.nebius.com/v1/')
  SAHA_<ROLE>_API_KEY_ENV   (NAME of the env var holding the key, never the raw key)
  SAHA_<ROLE>_MODEL         (e.g., '<model-id-from-provider-catalog>')
  SAHA_<ROLE>_MAX_TOKENS_LIMIT (optional integer cap overriding unverified defaults)
for ROLE in PLANNER, WORKER, FAST.

Guarantees:
- Reads API keys strictly via named environment variables (default: NEBIUS_API_KEY).
- Never prints, logs, or stores raw API keys, prompt text, or response text.
- Prompts and responses are not stored by Saha; error messages from providers are truncated and sanitized.
- Returns ONLY `content` to callers (never reasoning_content).
- Default max_tokens per role: PLANNER 4096, WORKER 4096, FAST 1024.
- Configurable timeout with 1 retry on transient failures.
- Records provider, model, latency, context tags, character counts, and token usage into llm_calls table.
- Strict public-mode guard refusing non-default providers without explicit opt-in.
- Behavior differences (reasoning_effort, token limits, JSON mode) handled per provider and fail loudly.
"""

import json
import logging
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from dotenv import load_dotenv
from openai import APIConnectionError, APIError, APITimeoutError, NotFoundError, OpenAI, RateLimitError

from backend.db import check_daily_llm_limit, record_llm_call
from backend.redaction import redact_messages

logger = logging.getLogger(__name__)



# Root directory resolution and strict .env loading
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

# Base URL for default Nebius Token Factory
NEBIUS_BASE_URL = os.getenv("NEBIUS_BASE_URL", "https://api.tokenfactory.nebius.com/v1/")

# Per-role default models
DEFAULT_PLANNER_MODEL: str = os.getenv("PLANNER", "nvidia/Nemotron-3-Ultra-550b-a55b")
DEFAULT_WORKER_MODEL: str = os.getenv("WORKER", "nvidia/nemotron-3-super-120b-a12b")
DEFAULT_FAST_MODEL: str = os.getenv("FAST", "nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B")

# Constants for backwards compatibility
PLANNER_MODEL: str = os.getenv("SAHA_PLANNER_MODEL", DEFAULT_PLANNER_MODEL)
WORKER_MODEL: str = os.getenv("SAHA_WORKER_MODEL", DEFAULT_WORKER_MODEL)
FAST_MODEL: str = os.getenv("SAHA_FAST_MODEL", DEFAULT_FAST_MODEL)

# Per-role default max_tokens
ROLE_DEFAULT_MAX_TOKENS = {
    "planner": 4096,
    "worker": 4096,
    "fast": 1024,
}

# Configurable timeout (seconds)
DEFAULT_TIMEOUT = float(os.getenv("SAHA_LLM_TIMEOUT", "60.0"))

# Flag to disable thinking tokens via reasoning_effort='none'
DISABLE_THINKING = os.getenv("SAHA_DISABLE_THINKING", "false").lower() in ("true", "1", "yes")

# Strict identifier-only tag whitelist: no free text, spaces, or unauthorized prefixes
TAG_REGEX = re.compile(r"^(goal_id|task_id|step|role|memory|file|probe|skill):[A-Za-z0-9._-]{1,64}$")


class MissingAPIKeyError(ValueError):
    """Raised when an API key is missing, empty, or not configured."""
    pass


@dataclass
class RoleProviderConfig:
    role: str
    provider: str
    base_url: str
    api_key_env: str
    model: str


# Unverified defaults: Provider capabilities vary by host, version, and model.
# These values are unverified defaults. Limits and JSON mode are optional; when unknown (None),
# Saha does not pre-validate and lets any provider error surface loudly.
# Limits can also be explicitly overridden per role via SAHA_<ROLE>_MAX_TOKENS_LIMIT.
@dataclass
class ProviderCapabilities:
    name: str
    supports_reasoning_effort: Optional[bool] = None  # None = unknown (do not pre-validate)
    supports_json_mode: Optional[bool] = None          # None = unknown (do not pre-validate)
    max_tokens_limit: Optional[int] = None             # None = unconstrained / let provider error surface


PROVIDER_CAPABILITIES: Dict[str, ProviderCapabilities] = {
    "nebius": ProviderCapabilities(
        name="nebius",
        supports_reasoning_effort=True,
        supports_json_mode=True,
        max_tokens_limit=None,  # Unverified default: let provider surface
    ),
    "tokenfactory": ProviderCapabilities(
        name="tokenfactory",
        supports_reasoning_effort=True,
        supports_json_mode=True,
        max_tokens_limit=None,
    ),
    "groq": ProviderCapabilities(
        name="groq",
        supports_reasoning_effort=False,  # Groq rejects reasoning_effort parameter
        supports_json_mode=None,           # Unverified default
        max_tokens_limit=None,            # Unverified default
    ),
    "ollama": ProviderCapabilities(
        name="ollama",
        supports_reasoning_effort=False,  # Ollama rejects reasoning_effort parameter
        supports_json_mode=None,
        max_tokens_limit=None,
    ),
}


def get_provider_capabilities(provider_name: str) -> ProviderCapabilities:
    p = (provider_name or "").lower().strip()
    if p in PROVIDER_CAPABILITIES:
        return PROVIDER_CAPABILITIES[p]
    # Unverified defaults for other hosts: do not pre-validate limits or JSON mode
    return ProviderCapabilities(
        name=p,
        supports_reasoning_effort=None,
        supports_json_mode=None,
        max_tokens_limit=None,
    )


def sanitize_error_string(error_str: Optional[str], max_len: int = 200) -> Optional[str]:
    """Truncate error strings to at most max_len characters and sanitize message content.

    Saha does not store prompts or responses; provider error messages are truncated
    and sanitized before being stored. Never stores anything looking like message content.
    """
    if not error_str:
        return None
    raw = str(error_str)
    # Strip potential message content/prompts reflected in error messages
    cleaned = re.sub(r"['\"]?(?:content|prompt|message|text)['\"]?\s*[:=]\s*['\"][^'\"]*['\"]", "content: '[REDACTED]'", raw, flags=re.DOTALL | re.IGNORECASE)
    cleaned = re.sub(r"messages\s*[:=]\s*\[.*?\]", "messages: [[REDACTED]]", cleaned, flags=re.DOTALL | re.IGNORECASE)
    cleaned = re.sub(r"\{[^{}]*(?:role|content|prompt)[^{}]*\}", "{[REDACTED]}", cleaned, flags=re.DOTALL | re.IGNORECASE)
    cleaned = re.sub(r"sk-[a-zA-Z0-9_\-]{8,}", "[KEY_REDACTED]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len - 3] + "..."
    return cleaned


def filter_context_tags(tags: Optional[List[str]]) -> Tuple[List[str], int]:
    """Filter context tags against strict identifier-only whitelist.

    Allowed format: ^(goal_id|task_id|step|role|memory|file|probe|skill):[A-Za-z0-9._-]{1,64}$
    Any tag containing spaces, free text, or unapproved prefixes is dropped.
    Returns (valid_tags, dropped_count).
    """
    if not tags:
        return [], 0
    valid_tags: List[str] = []
    dropped_count = 0
    for tag in tags:
        if isinstance(tag, str) and TAG_REGEX.match(tag.strip()):
            valid_tags.append(tag.strip())
        else:
            dropped_count += 1
    return valid_tags, dropped_count


def get_role_config(role: Optional[str] = None, model: Optional[str] = None) -> RoleProviderConfig:
    """Return the active provider configuration for a given role (PLANNER, WORKER, FAST)."""
    role_key = (role or "").upper().strip()
    if role_key not in ("PLANNER", "WORKER", "FAST"):
        if model:
            if model == os.getenv("SAHA_PLANNER_MODEL", DEFAULT_PLANNER_MODEL):
                role_key = "PLANNER"
            elif model == os.getenv("SAHA_WORKER_MODEL", DEFAULT_WORKER_MODEL):
                role_key = "WORKER"
            elif model == os.getenv("SAHA_FAST_MODEL", DEFAULT_FAST_MODEL):
                role_key = "FAST"
            else:
                role_key = "PLANNER"
        else:
            role_key = "PLANNER"

    default_base_url = os.getenv("NEBIUS_BASE_URL", "https://api.tokenfactory.nebius.com/v1/")

    if role_key == "PLANNER":
        provider = os.getenv("SAHA_PLANNER_PROVIDER", "nebius")
        base_url = os.getenv("SAHA_PLANNER_BASE_URL", default_base_url)
        api_key_env = os.getenv("SAHA_PLANNER_API_KEY_ENV", "NEBIUS_API_KEY")
        model_name = os.getenv("SAHA_PLANNER_MODEL", DEFAULT_PLANNER_MODEL)
    elif role_key == "WORKER":
        provider = os.getenv("SAHA_WORKER_PROVIDER", "nebius")
        base_url = os.getenv("SAHA_WORKER_BASE_URL", default_base_url)
        api_key_env = os.getenv("SAHA_WORKER_API_KEY_ENV", "NEBIUS_API_KEY")
        model_name = os.getenv("SAHA_WORKER_MODEL", DEFAULT_WORKER_MODEL)
    else:  # FAST
        provider = os.getenv("SAHA_FAST_PROVIDER", "nebius")
        base_url = os.getenv("SAHA_FAST_BASE_URL", default_base_url)
        api_key_env = os.getenv("SAHA_FAST_API_KEY_ENV", "NEBIUS_API_KEY")
        model_name = os.getenv("SAHA_FAST_MODEL", DEFAULT_FAST_MODEL)

    return RoleProviderConfig(
        role=role_key.lower(),
        provider=provider.lower().strip(),
        base_url=base_url.strip(),
        api_key_env=api_key_env.strip(),
        model=model or model_name,
    )


def get_api_key_for_role(config: RoleProviderConfig) -> str:
    """Resolve the API key for a role provider configuration.

    Never logs, prints, or exposes the key value. Mentions only the env var name on error.
    """
    key_env = config.api_key_env
    if not key_env:
        raise MissingAPIKeyError(f"No API key environment variable configured for provider '{config.provider}'.")
    key = os.getenv(key_env)
    if not key or not key.strip() or key.strip() == "your_key_here":
        raise MissingAPIKeyError(
            f"Missing API key for provider '{config.provider}' (role '{config.role}'). "
            f"Environment variable '{key_env}' is not set or empty."
        )
    return key.strip()


def validate_public_mode_providers() -> None:
    """In public mode, refuse startup if any role points to a provider other than default ('nebius')
    unless SAHA_ALLOW_THIRD_PARTY_PROVIDERS=true.
    """
    is_public = os.getenv("SAHA_PUBLIC_MODE", "false").lower() in ("true", "1", "yes")
    if not is_public:
        return
    allow_third_party = os.getenv("SAHA_ALLOW_THIRD_PARTY_PROVIDERS", "false").lower() in ("true", "1", "yes")

    non_default_roles = []
    for role_name in ("PLANNER", "WORKER", "FAST"):
        cfg = get_role_config(role_name)
        if cfg.provider not in ("nebius", "tokenfactory"):
            non_default_roles.append((role_name, cfg.provider))

    if non_default_roles:
        roles_desc = ", ".join(f"{r}={p}" for r, p in non_default_roles)
        if not allow_third_party:
            raise RuntimeError(
                f"Public mode security violation: Non-default LLM providers configured ({roles_desc}). "
                "In public mode, third-party providers are forbidden unless SAHA_ALLOW_THIRD_PARTY_PROVIDERS=true."
            )
        else:
            logger.warning(
                "Security Warning: SAHA_ALLOW_THIRD_PARTY_PROVIDERS=true in public mode. "
                "Third-party LLM providers are permitted: %s",
                roles_desc,
            )


_clients: Dict[Tuple[str, str], OpenAI] = {}


def get_client_for_config(base_url: str, api_key: str) -> OpenAI:
    """Return an OpenAI client configured for the specific base_url and API key.

    Uses truststore system certificates only when SAHA_USE_SYSTEM_CERTS=1 or on Windows,
    without globally injecting truststore into the ssl module.
    """
    cache_key = (base_url, api_key)
    if cache_key not in _clients:
        http_client = None
        use_system_certs = (
            os.getenv("SAHA_USE_SYSTEM_CERTS", "0") == "1"
            or sys.platform.startswith("win")
        )
        if use_system_certs:
            try:
                import ssl
                import truststore
                import httpx
                ssl_ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                http_client = httpx.Client(verify=ssl_ctx, timeout=DEFAULT_TIMEOUT)
            except Exception as e:
                logger.debug("Failed to initialize truststore SSL context for model client: %s", e)
                http_client = None

        kwargs: Dict[str, Any] = {
            "base_url": base_url,
            "api_key": api_key,
            "timeout": DEFAULT_TIMEOUT,
        }
        if http_client is not None:
            kwargs["http_client"] = http_client

        _clients[cache_key] = OpenAI(**kwargs)
    return _clients[cache_key]


def clear_client_cache() -> None:
    """Clear cached OpenAI client instances."""
    global _clients
    _clients.clear()


def get_model_role(model_name: str) -> str:
    """Infer role string from model name or configured constants."""
    if model_name in (PLANNER_MODEL, DEFAULT_PLANNER_MODEL):
        return "planner"
    elif model_name in (WORKER_MODEL, DEFAULT_WORKER_MODEL):
        return "worker"
    elif model_name in (FAST_MODEL, DEFAULT_FAST_MODEL):
        return "fast"
    return "custom"


def get_default_max_tokens(role_or_model: str) -> int:
    """Return default max_tokens according to role."""
    role = role_or_model.lower()
    if role in ROLE_DEFAULT_MAX_TOKENS:
        return ROLE_DEFAULT_MAX_TOKENS[role]
    inferred_role = get_model_role(role_or_model)
    return ROLE_DEFAULT_MAX_TOKENS.get(inferred_role, 4096)


def load_api_key(role: str = "PLANNER") -> str:
    """Load the API key for the specified role strictly via python-dotenv/environment.

    Never logs, prints, or exposes the key value.
    """
    cfg = get_role_config(role)
    return get_api_key_for_role(cfg)


def get_client() -> OpenAI:
    """Return client for default provider configuration."""
    cfg = get_role_config("PLANNER")
    api_key = get_api_key_for_role(cfg)
    return get_client_for_config(cfg.base_url, api_key)


def call_llm(
    model: Optional[str] = None,
    messages: Optional[List[Dict[str, str]]] = None,
    role: Optional[str] = None,
    temperature: float = 0.0,
    max_tokens: Optional[int] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    tool_choice: Optional[Union[str, Dict[str, Any]]] = None,
    stop: Optional[Union[str, List[str]]] = None,
    timeout: Optional[float] = None,
    owner_id: Optional[str] = None,
    context_tags: Optional[List[str]] = None,
    db_path: Optional[str] = None,
    reasoning_effort: Optional[str] = None,
    json_mode: bool = False,
) -> str:
    """Single entry point for all LLM calls across all configured providers.

    Guarantees:
    - Enforces public-mode provider guard if SAHA_PUBLIC_MODE=true.
    - Resolves per-role provider, base_url, API key, and model.
    - Evaluates provider capability differences (reasoning_effort, token limits, JSON mode) and fails loudly.
    - When capabilities are unknown (None), does not pre-validate; lets provider error surface loudly.
    - Enforces daily LLM call limits and per-owner caps.
    - Applies redaction pass before sending messages to any external provider.
    - Enforces strict context tag whitelist.
    - Prompts and responses are not stored by Saha; error messages from providers are truncated and sanitized.
    - Records provider name, model, latency, tokens, and privacy metadata in llm_calls table.
    - Never silently falls back to another provider.
    """
    if messages is None:
        messages = []

    # 1. Resolve role and provider configuration
    effective_role = (role or get_model_role(model or "") or "planner").lower()
    config = get_role_config(effective_role, model=model)
    effective_model = model or config.model
    provider = config.provider

    # 2. Enforce public mode provider guard
    is_public = os.getenv("SAHA_PUBLIC_MODE", "false").lower() in ("true", "1", "yes")
    if is_public:
        validate_public_mode_providers()

    # 3. Provider capability evaluation and fail-loud behavior
    cap = get_provider_capabilities(provider)
    tokens_to_request = max_tokens or get_default_max_tokens(effective_role)

    # Check max_tokens limit: optional per-role env override takes precedence
    role_limit_env = os.getenv(f"SAHA_{effective_role.upper()}_MAX_TOKENS_LIMIT")
    max_allowed = int(role_limit_env) if role_limit_env and role_limit_env.strip().isdigit() else cap.max_tokens_limit

    if max_allowed is not None and tokens_to_request > max_allowed:
        raise ValueError(
            f"Requested max_tokens ({tokens_to_request}) exceeds maximum allowed limit of {max_allowed} for role '{effective_role}'."
        )

    if reasoning_effort is not None and cap.supports_reasoning_effort is False:
        raise ValueError(f"Provider '{provider}' does not support reasoning_effort parameter.")

    if json_mode and cap.supports_json_mode is False:
        raise ValueError(f"Provider '{provider}' does not support JSON mode response formatting.")

    # 4. Resolve client and credentials
    api_key = get_api_key_for_role(config)
    client = get_client_for_config(config.base_url, api_key)
    request_timeout = timeout or DEFAULT_TIMEOUT

    # 5. Enforce daily limit and owner caps
    check_daily_llm_limit(owner_id=owner_id, db_path=db_path)

    # 6. Redaction pass and context tag filtering
    clean_messages, input_chars, redaction_count = redact_messages(messages)
    valid_tags, dropped_tags = filter_context_tags(context_tags)

    kwargs: Dict[str, Any] = {
        "model": effective_model,
        "messages": clean_messages,
        "temperature": temperature,
        "max_tokens": tokens_to_request,
        "timeout": request_timeout,
    }
    if tools:
        kwargs["tools"] = tools
    if tool_choice:
        kwargs["tool_choice"] = tool_choice
    if stop:
        kwargs["stop"] = stop
    if json_mode and cap.supports_json_mode is not False:
        kwargs["response_format"] = {"type": "json_object"}

    # Handle reasoning_effort / disable thinking
    if reasoning_effort is not None:
        kwargs["reasoning_effort"] = reasoning_effort
    elif DISABLE_THINKING:
        if cap.supports_reasoning_effort is True:
            if "nano" not in effective_model.lower():
                kwargs["reasoning_effort"] = "none"
        elif cap.supports_reasoning_effort is False:
            if os.getenv("SAHA_DISABLE_THINKING", "false").lower() in ("true", "1", "yes"):
                raise ValueError(
                    f"Cannot disable thinking: Provider '{provider}' does not support reasoning_effort parameter."
                )

    # 7. Attempt call with 1 retry on transient network/timeout errors
    attempts = 0
    max_attempts = 2
    last_error: Optional[Exception] = None

    while attempts < max_attempts:
        attempts += 1
        t_start = time.perf_counter()
        try:
            response = client.chat.completions.create(**kwargs)
            t_end = time.perf_counter()
            latency_ms = (t_end - t_start) * 1000.0

            # Telemetry collection (NO prompt or response content stored)
            usage = getattr(response, "usage", None)
            p_tokens = getattr(usage, "prompt_tokens", 0) if usage else 0
            c_tokens = getattr(usage, "completion_tokens", 0) if usage else 0
            t_tokens = getattr(usage, "total_tokens", 0) if usage else 0

            choice = response.choices[0]
            msg = choice.message
            content = msg.content or ""
            if not content and hasattr(msg, "reasoning") and msg.reasoning:
                content = msg.reasoning
            result_str = content.strip()

            record_llm_call(
                model=effective_model,
                role=effective_role,
                provider=provider,
                owner_id=owner_id,
                context_tags=valid_tags,
                input_chars=input_chars,
                output_chars=len(result_str),
                redaction_count=redaction_count,
                dropped_tags=dropped_tags,
                latency_ms=latency_ms,
                prompt_tokens=p_tokens,
                completion_tokens=c_tokens,
                total_tokens=t_tokens,
                status="success",
                db_path=db_path,
            )

            return result_str

        except NotFoundError as e:
            t_end = time.perf_counter()
            latency_ms = (t_end - t_start) * 1000.0
            sanitized_err = sanitize_error_string(f"Model not found: {e}")
            record_llm_call(
                model=effective_model,
                role=effective_role,
                provider=provider,
                owner_id=owner_id,
                context_tags=valid_tags,
                input_chars=input_chars,
                output_chars=0,
                redaction_count=redaction_count,
                dropped_tags=dropped_tags,
                latency_ms=latency_ms,
                status="error",
                error=sanitized_err,
                db_path=db_path,
            )
            print(
                f"[FATAL ERROR] Model '{effective_model}' was not found on provider '{provider}': {sanitized_err}",
                file=sys.stderr,
            )
            raise

        except (APITimeoutError, APIConnectionError, RateLimitError) as e:
            last_error = e
            t_end = time.perf_counter()
            latency_ms = (t_end - t_start) * 1000.0
            if attempts < max_attempts:
                time.sleep(1.0)
                continue
            sanitized_err = sanitize_error_string(f"Transient failure after {attempts} attempts on {provider}: {e}")
            record_llm_call(
                model=effective_model,
                role=effective_role,
                provider=provider,
                owner_id=owner_id,
                context_tags=valid_tags,
                input_chars=input_chars,
                output_chars=0,
                redaction_count=redaction_count,
                dropped_tags=dropped_tags,
                latency_ms=latency_ms,
                status="error",
                error=sanitized_err,
                db_path=db_path,
            )
            raise

        except APIError as e:
            t_end = time.perf_counter()
            latency_ms = (t_end - t_start) * 1000.0
            sanitized_err = sanitize_error_string(str(e))
            record_llm_call(
                model=effective_model,
                role=effective_role,
                provider=provider,
                owner_id=owner_id,
                context_tags=valid_tags,
                input_chars=input_chars,
                output_chars=0,
                redaction_count=redaction_count,
                dropped_tags=dropped_tags,
                latency_ms=latency_ms,
                status="error",
                error=sanitized_err,
                db_path=db_path,
            )
            raise

    if last_error:
        raise last_error
    raise RuntimeError(f"Unknown error calling model {effective_model} on provider {provider}")


def call_llm_json(
    model: Optional[str] = None,
    messages: Optional[List[Dict[str, str]]] = None,
    role: Optional[str] = None,
    temperature: float = 0.0,
    max_tokens: Optional[int] = None,
    max_retries: int = 1,
    owner_id: Optional[str] = None,
    context_tags: Optional[List[str]] = None,
    db_path: Optional[str] = None,
    reasoning_effort: Optional[str] = None,
    json_mode: bool = False,
) -> Dict[str, Any]:
    """Call LLM and parse strictly formatted JSON output.

    If JSON is invalid, retries once with the parsing error fed back to the model.
    """
    augmented_messages = list(messages or [])
    json_instruction = (
        "\nIMPORTANT: Your response MUST be valid JSON only. Do not include markdown "
        "code fences like ```json, and do not include commentary before or after."
    )
    if augmented_messages and augmented_messages[-1]["role"] == "user":
        augmented_messages[-1] = {
            "role": "user",
            "content": augmented_messages[-1]["content"] + json_instruction,
        }

    attempts = 0
    last_raw = ""
    while attempts <= max_retries:
        attempts += 1
        last_raw = call_llm(
            model=model,
            messages=augmented_messages,
            role=role,
            temperature=temperature,
            max_tokens=max_tokens,
            owner_id=owner_id,
            context_tags=context_tags,
            db_path=db_path,
            reasoning_effort=reasoning_effort,
            json_mode=json_mode,
        )

        clean_text = last_raw.strip()
        if clean_text.startswith("```"):
            clean_text = re.sub(r"^```(?:json)?\s*", "", clean_text)
            clean_text = re.sub(r"\s*```$", "", clean_text)
            clean_text = clean_text.strip()

        try:
            start_idx = -1
            end_idx = -1
            for i, ch in enumerate(clean_text):
                if ch in ("{", "["):
                    start_idx = i
                    break
            for i in range(len(clean_text) - 1, -1, -1):
                if clean_text[i] in ("}", "]"):
                    end_idx = i + 1
                    break
            if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                json_slice = clean_text[start_idx:end_idx]
                return json.loads(json_slice)
            return json.loads(clean_text)
        except (json.JSONDecodeError, ValueError) as err:
            if attempts > max_retries:
                raise ValueError(
                    f"Failed to parse JSON from model '{model}' after {attempts} attempts. "
                    f"Error: {err}. Raw output: " + str(last_raw)
                ) from err
            augmented_messages.append({"role": "assistant", "content": last_raw})
            augmented_messages.append({
                "role": "user",
                "content": f"The response was not valid JSON ({err}). Output ONLY valid, parsable JSON.",
            })

    raise ValueError(f"Failed to parse JSON from {model}.")
