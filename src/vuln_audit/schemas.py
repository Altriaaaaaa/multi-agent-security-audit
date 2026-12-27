"""Typed schemas for slices, tool reports, pipeline traces, and audit outputs."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ChecklistResult(BaseModel):
    memory: str = "N/A"
    integer: str = "N/A"
    boundary: str = "N/A"
    concurrency: str = "N/A"
    error_paths: str = "N/A"
    logic: str = "N/A"


class LLMUsage(BaseModel):
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: float = 0.0


class FindingResult(BaseModel):
    file: str = "<snippet>"
    function_name: str = "unknown"
    language: str = "c"
    line_start: int = 1
    line_end: int = 1
    sink_type: str | None = None
    sink_category: str = "generic"
    risk_level: str = "medium"
    final_verdict: str = "safe"  # "vuln" | "safe"
    final_method: str = ""
    final_confidence: float = 0.0
    cwe_id: str = ""
    line_numbers: list[int] = Field(default_factory=list)
    reasoning: str = ""
    remediation: str = ""
    checklist: ChecklistResult | None = None
    agent_trace: dict[str, Any] = Field(default_factory=dict)
    quality_warnings: list[str] = Field(default_factory=list)
    cache_hit: bool = False
    usage: LLMUsage = Field(default_factory=LLMUsage)


class SCAVulnerability(BaseModel):
    package: str
    version: str
    ecosystem: str = ""
    cve_id: str
    severity: str = "UNKNOWN"
    cvss_score: str | float | None = None
    fixed_version: str = ""
    summary: str = ""
    url: str = ""


class AuditReport(BaseModel):
    target: str
    preset: str
    model: str = ""
    total_files: int = 0
    total_slices: int = 0
    vulnerable_count: int = 0
    safe_count: int = 0
    findings: list[FindingResult] = Field(default_factory=list)
    sca_vulnerabilities: list[SCAVulnerability] = Field(default_factory=list)
    total_usage: LLMUsage = Field(default_factory=LLMUsage)
