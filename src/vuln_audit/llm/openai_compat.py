"""OpenAI-compatible HTTP client with resilient retries, usage tracking, and extra_body support."""

from __future__ import annotations

import random
import threading
import time
from typing import Any

import requests

from vuln_audit.config import AppConfig, LLMSettings
from vuln_audit.llm.base import BaseLLMClient
from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

_RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class OpenAIClient(BaseLLMClient):
    """OpenAI-compatible /chat/completions client (DeepSeek, OpenAI, GLM, vLLM, etc.)."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.deepseek.com",
        model: str = "deepseek-flash",
        default_temperature: float = 0.1,
        default_max_tokens: int = 4096,
        timeout: int = 120,
        max_retries: int = 3,
        thinking: str | None = None,
        extra_body: dict[str, Any] | None = None,
        retry_base_delay: float = 1.0,
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.default_temperature = default_temperature
        self.default_max_tokens = default_max_tokens
        self.timeout = timeout
        self.max_retries = max(1, int(max_retries))
        self.thinking = thinking
        self.extra_body = dict(extra_body or {})
        self.retry_base_delay = retry_base_delay

        self._chat_url = (
            self.base_url
            if self.base_url.endswith("/chat/completions")
            else f"{self.base_url}/chat/completions"
        )
        self._models_url = (
            self.base_url.rsplit("/chat/completions", 1)[0] + "/models"
            if self.base_url.endswith("/chat/completions")
            else f"{self.base_url}/models"
        )
        self._usage_lock = threading.Lock()
        self._usage = {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "latency_ms": 0.0,
        }

    def get_usage_snapshot(self) -> dict[str, Any]:
        with self._usage_lock:
            return dict(self._usage)

    def check_health(self) -> bool:
        """Verify API reachability using lightweight /models first to avoid burning tokens."""
        if not self.api_key:
            return False
        try:
            resp = requests.get(self._models_url, headers=self._headers(), timeout=15)
            if resp.status_code == 200:
                return True
            if resp.status_code in (401, 403):
                return False
        except requests.RequestException:
            pass

        # Fallback: minimal completion probe for gateways without /models
        try:
            resp = requests.post(
                self._chat_url,
                headers=self._headers(),
                json={
                    "model": self.model,
                    "messages": [{"role": "user", "content": "ok"}],
                    "max_tokens": 1,
                },
                timeout=20,
            )
            return resp.status_code == 200
        except requests.RequestException:
            return False

    def generate(
        self,
        prompt: str,
        *,
        system: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        eff_max_tokens = max_tokens or self.default_max_tokens
        if self.thinking == "enabled":
            # Ensure reasoning_tokens never starve final JSON content
            eff_max_tokens = max(eff_max_tokens, 4096)

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.default_temperature if temperature is None else temperature,
            "max_tokens": eff_max_tokens,
        }
        if self.thinking in ("enabled", "disabled"):
            payload["thinking"] = {"type": self.thinking}
        if self.extra_body:
            payload.update(self.extra_body)

        last_error: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            t0 = time.perf_counter()
            try:
                resp = requests.post(
                    self._chat_url,
                    headers=self._headers(),
                    json=payload,
                    timeout=self.timeout,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0

                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    delay = self._compute_backoff(attempt)
                    logger.warning(
                        "LLM HTTP %s (attempt %d/%d), retrying in %.1fs...",
                        resp.status_code,
                        attempt,
                        self.max_retries,
                        delay,
                    )
                    time.sleep(delay)
                    continue

                resp.raise_for_status()
                data = resp.json()
                self._record_usage(data.get("usage", {}), elapsed_ms)

                choices = data.get("choices", [])
                if choices:
                    content = choices[0].get("message", {}).get("content", "")
                    return str(content) if content is not None else ""
                return ""

            except requests.HTTPError as exc:
                status = exc.response.status_code if exc.response is not None else None
                last_error = exc
                if status in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    delay = self._compute_backoff(attempt)
                    logger.warning(
                        "LLM HTTPError %s (attempt %d/%d), retrying in %.1fs...",
                        status,
                        attempt,
                        self.max_retries,
                        delay,
                    )
                    time.sleep(delay)
                    continue
                raise

            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = exc
                if attempt < self.max_retries:
                    delay = self._compute_backoff(attempt)
                    logger.warning(
                        "LLM network error (%s) on attempt %d/%d, retrying in %.1fs...",
                        type(exc).__name__,
                        attempt,
                        self.max_retries,
                        delay,
                    )
                    time.sleep(delay)
                    continue
                raise

        raise last_error or RuntimeError("LLM API generation failed")

    def _compute_backoff(self, attempt: int) -> float:
        base = min(self.retry_base_delay * (2 ** (attempt - 1)), 30.0)
        return base + random.uniform(0.0, min(0.5, base * 0.25))

    def _record_usage(self, usage: dict[str, Any], latency_ms: float) -> None:
        with self._usage_lock:
            self._usage["calls"] += 1
            self._usage["prompt_tokens"] += int(usage.get("prompt_tokens", 0) or 0)
            self._usage["completion_tokens"] += int(usage.get("completion_tokens", 0) or 0)
            self._usage["total_tokens"] += int(usage.get("total_tokens", 0) or 0)
            self._usage["latency_ms"] += round(latency_ms, 2)

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }


def create_llm_client(config: AppConfig | LLMSettings | dict[str, Any] | None = None) -> BaseLLMClient:
    """Create the configured LLM client from AppConfig, LLMSettings, or dict."""
    if isinstance(config, AppConfig):
        settings = config.resolve_llm_settings()
    elif isinstance(config, LLMSettings):
        settings = config
    elif isinstance(config, dict):
        settings = LLMSettings.model_validate(config)
    else:
        settings = AppConfig().resolve_llm_settings()

    if settings.provider == "ollama":
        from vuln_audit.llm.ollama_client import OllamaClient

        return OllamaClient(
            host=settings.host,
            model=settings.model,
            default_temperature=settings.temperature,
            default_max_tokens=settings.max_tokens,
            timeout=settings.timeout,
            max_retries=settings.max_retries,
        )

    if not settings.api_key:
        raise ValueError(
            "Missing API key for OpenAI-compatible provider. "
            "Set DEEPSEEK_API_KEY / OPENAI_API_KEY / VULN_AUDIT_API_KEY in .env or environment."
        )

    return OpenAIClient(
        api_key=settings.api_key,
        base_url=settings.base_url,
        model=settings.model,
        default_temperature=settings.temperature,
        default_max_tokens=settings.max_tokens,
        timeout=settings.timeout,
        max_retries=settings.max_retries,
        thinking=settings.thinking,
        extra_body=settings.extra_body,
    )
