"""Abstract LLM client interface with optional usage telemetry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseLLMClient(ABC):
    """Interface implemented by all LLM providers and mock test doubles."""

    model: str = "unknown"

    def get_usage_snapshot(self) -> dict[str, Any]:
        """Return cumulative usage metrics (calls, tokens, latency_ms)."""
        return {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "latency_ms": 0.0,
        }

    @abstractmethod
    def check_health(self) -> bool:
        """Return True if the provider endpoint and credentials appear reachable."""

    @abstractmethod
    def generate(
        self,
        prompt: str,
        *,
        system: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        """Return raw completion text for *prompt*."""

    def generate_with_json(
        self,
        prompt: str,
        *,
        system: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any] | None:
        """Generate completion text and parse JSON robustly."""
        from vuln_audit.llm.json_parser import parse_json

        text = self.generate(
            prompt,
            system=system,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        return parse_json(text, mode="robust")
