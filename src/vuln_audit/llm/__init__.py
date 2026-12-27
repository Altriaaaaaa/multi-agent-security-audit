"""LLM client abstraction, OpenAI-compatible & Ollama clients, and JSON parser."""

from vuln_audit.llm.base import BaseLLMClient
from vuln_audit.llm.json_parser import parse_checklist_reasoning, parse_json
from vuln_audit.llm.ollama_client import OllamaClient
from vuln_audit.llm.openai_compat import OpenAIClient, create_llm_client

__all__ = [
    "BaseLLMClient",
    "OpenAIClient",
    "OllamaClient",
    "create_llm_client",
    "parse_json",
    "parse_checklist_reasoning",
]
