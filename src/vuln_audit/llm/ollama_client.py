"""Local Ollama REST API client with retry and latency telemetry."""

from __future__ import annotations

import time
from typing import Any

import requests

from vuln_audit.llm.base import BaseLLMClient
from vuln_audit.utils.logger import setup_logger

logger = setup_logger()


class OllamaClient(BaseLLMClient):
    """Ollama /api/generate client."""

    def __init__(
        self,
        host: str = "http://localhost:11434",
        model: str = "deepseek-r1:8b",
        default_temperature: float = 0.1,
        default_max_tokens: int = 2048,
        timeout: int = 180,
        max_retries: int = 3,
    ) -> None:
        self.host = host.rstrip("/")
        self.model = model
        self.default_temperature = default_temperature
        self.default_max_tokens = default_max_tokens
        self.timeout = timeout
        self.max_retries = max(1, int(max_retries))
        self._usage = {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "latency_ms": 0.0,
        }

    def get_usage_snapshot(self) -> dict[str, Any]:
        return dict(self._usage)

    def check_health(self) -> bool:
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=5)
            if resp.status_code == 200:
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                return any(self.model in m or m in self.model for m in models)
            return False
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
        payload: dict[str, Any] = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": self.default_temperature if temperature is None else temperature,
                "num_predict": max_tokens or self.default_max_tokens,
            },
        }
        if system:
            payload["system"] = system

        last_error: Exception | None = None
        for attempt in range(1, self.max_retries + 1):
            t0 = time.perf_counter()
            try:
                resp = requests.post(
                    f"{self.host}/api/generate",
                    json=payload,
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                data = resp.json()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self._usage["calls"] += 1
                self._usage["prompt_tokens"] += int(data.get("prompt_eval_count", 0) or 0)
                self._usage["completion_tokens"] += int(data.get("eval_count", 0) or 0)
                self._usage["total_tokens"] = (
                    self._usage["prompt_tokens"] + self._usage["completion_tokens"]
                )
                self._usage["latency_ms"] += round(elapsed_ms, 2)
                return str(data.get("response", ""))
            except requests.RequestException as exc:
                last_error = exc
                if attempt < self.max_retries:
                    delay = min(2 ** (attempt - 1), 10)
                    logger.warning("Ollama error (%s), retrying in %ds...", exc, delay)
                    time.sleep(delay)
                    continue
                raise

        raise last_error or RuntimeError("Ollama generation failed")
