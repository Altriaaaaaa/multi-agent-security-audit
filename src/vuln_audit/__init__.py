"""VulnAudit-Agent: Tool-Aware Multi-Agent Zero-Shot Code Security Auditor."""

from __future__ import annotations

__version__ = "1.0.0"

from vuln_audit.config import AppConfig, load_config
from vuln_audit.pipeline.orchestrator import get_params, run_pipeline
from vuln_audit.scanner.code_slicer import CodeSlicer

__all__ = [
    "__version__",
    "AppConfig",
    "load_config",
    "CodeSlicer",
    "get_params",
    "run_pipeline",
]
