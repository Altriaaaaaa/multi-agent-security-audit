"""Unified configuration management with .env loading and ${VAR} expansion."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field

_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env_vars(obj: Any) -> Any:
    """Recursively expand ${ENV_VAR} placeholders in loaded YAML structures."""
    if isinstance(obj, str):
        return _ENV_VAR_PATTERN.sub(lambda m: os.environ.get(m.group(1), ""), obj)
    if isinstance(obj, dict):
        return {k: _expand_env_vars(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand_env_vars(v) for v in obj]
    return obj


class LLMSettings(BaseModel):
    provider: str = "openai"
    base_url: str = "https://api.deepseek.com"
    model: str = "deepseek-flash"
    api_key: str = ""
    host: str = "http://localhost:11434"
    temperature: float = 0.1
    max_tokens: int = 4096
    timeout: int = 120
    max_retries: int = 3
    thinking: str | None = "disabled"  # "enabled" | "disabled" | None
    extra_body: dict[str, Any] = Field(default_factory=dict)


class PipelineSettings(BaseModel):
    preset: str = "v4"
    enable_rag: bool = False
    tools: list[str] = Field(default_factory=lambda: ["codeslicer"])


class ScannerSettings(BaseModel):
    supported_languages: list[str] = Field(default_factory=lambda: ["c", "python"])
    enable_dataflow: bool = True
    enable_sanitization: bool = True


class CacheSettings(BaseModel):
    enabled: bool = True
    cache_dir: str = "./.cache/vuln_audit"
    ttl_hours: int = 24


class RAGSettings(BaseModel):
    vector_db_path: str = "./data/vector_db"
    embedding_model: str = "BAAI/bge-m3"
    top_k: int = 3
    similarity_threshold: float = 0.35


class LoggingSettings(BaseModel):
    level: str = "INFO"


class AppConfig(BaseModel):
    llm: LLMSettings = Field(default_factory=LLMSettings)
    ollama: LLMSettings = Field(
        default_factory=lambda: LLMSettings(
            provider="ollama",
            host="http://localhost:11434",
            model="deepseek-r1:8b",
            timeout=180,
        )
    )
    pipeline: PipelineSettings = Field(default_factory=PipelineSettings)
    scanner: ScannerSettings = Field(default_factory=ScannerSettings)
    cache: CacheSettings = Field(default_factory=CacheSettings)
    rag: RAGSettings = Field(default_factory=RAGSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)

    def resolve_llm_settings(self) -> LLMSettings:
        """Return active LLM settings, falling back to standard env vars if api_key is empty."""
        if self.llm.provider == "ollama":
            return self.ollama.model_copy(update={"provider": "ollama"})

        settings = self.llm.model_copy()
        if not settings.api_key:
            for env_name in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "GLM_API_KEY"):
                val = os.environ.get(env_name, "").strip()
                if val:
                    settings.api_key = val
                    if env_name == "OPENAI_API_KEY" and settings.base_url == "https://api.deepseek.com":
                        settings.base_url = "https://api.openai.com/v1"
                        settings.thinking = None
                        if settings.model == "deepseek-flash":
                            settings.model = "gpt-4o-mini"
                    elif env_name == "GLM_API_KEY" and settings.base_url == "https://api.deepseek.com":
                        settings.base_url = "https://open.bigmodel.cn/api/paas/v4"
                        if settings.model == "deepseek-flash":
                            settings.model = "glm-4-flash"
                    break
        return settings


def find_dotenv_file(start: Path | None = None) -> Path | None:
    """Search upward from start (or cwd) for a .env file."""
    cur = (start or Path.cwd()).resolve()
    for _ in range(5):
        candidate = cur / ".env"
        if candidate.is_file():
            return candidate
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def load_config(
    config_path: str | Path | None = None,
    *,
    env_file: str | Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> AppConfig:
    """Load configuration with precedence: overrides > env vars > YAML > defaults."""
    dotenv_path = Path(env_file) if env_file else find_dotenv_file()
    if dotenv_path and dotenv_path.is_file():
        load_dotenv(dotenv_path, override=False)

    raw: dict[str, Any] = {}
    resolved_cfg: Path | None = Path(config_path) if config_path else None
    if resolved_cfg is None:
        for cand in (
            Path.cwd() / "config.yaml",
            Path(__file__).resolve().parents[2] / "config.yaml",
        ):
            if cand.is_file():
                resolved_cfg = cand
                break

    if resolved_cfg is not None:
        if not resolved_cfg.is_file():
            raise FileNotFoundError(f"Config file not found: {resolved_cfg}")
        loaded = yaml.safe_load(resolved_cfg.read_text(encoding="utf-8")) or {}
        if isinstance(loaded, dict):
            raw = _expand_env_vars(loaded)

    # Apply direct env var overrides for convenient 12-factor deployment
    env_llm = raw.setdefault("llm", {})
    if os.environ.get("VULN_AUDIT_PROVIDER"):
        env_llm["provider"] = os.environ["VULN_AUDIT_PROVIDER"]
    if os.environ.get("VULN_AUDIT_BASE_URL"):
        env_llm["base_url"] = os.environ["VULN_AUDIT_BASE_URL"]
    if os.environ.get("VULN_AUDIT_MODEL"):
        env_llm["model"] = os.environ["VULN_AUDIT_MODEL"]
    if os.environ.get("VULN_AUDIT_API_KEY"):
        env_llm["api_key"] = os.environ["VULN_AUDIT_API_KEY"]
    if os.environ.get("VULN_AUDIT_THINKING"):
        env_llm["thinking"] = os.environ["VULN_AUDIT_THINKING"]

    if overrides:
        for section, vals in overrides.items():
            if isinstance(vals, dict) and isinstance(raw.get(section), dict):
                raw[section] = {**raw[section], **vals}
            else:
                raw[section] = vals

    return AppConfig.model_validate(raw)
