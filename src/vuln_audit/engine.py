"""High-level AuditEngine facade for snippet, single-file, and directory audits."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from vuln_audit.config import AppConfig, load_config
from vuln_audit.llm.base import BaseLLMClient
from vuln_audit.llm.openai_compat import create_llm_client
from vuln_audit.pipeline.orchestrator import get_params, run_pipeline
from vuln_audit.pipeline.strategies import StageCallback
from vuln_audit.scanner.code_slicer import CodeSlicer
from vuln_audit.scanner.plugins.codeql_runner import run_codeql_batch
from vuln_audit.scanner.plugins.semgrep_runner import run_semgrep_batch
from vuln_audit.scanner.sca_scanner import SCAScanner
from vuln_audit.schemas import AuditReport, ChecklistResult, FindingResult, LLMUsage, SCAVulnerability
from vuln_audit.utils.cache import CacheManager
from vuln_audit.utils.file_utils import detect_language, find_source_files
from vuln_audit.utils.logger import setup_logger

logger = setup_logger()


class AuditEngine:
    """End-to-end security auditing engine combining AST slicing, optional SAST, V4 agents, and SCA."""

    def __init__(
        self,
        config: AppConfig | None = None,
        client: BaseLLMClient | None = None,
        *,
        preset: str | None = None,
        tools: list[str] | None = None,
        use_cache: bool | None = None,
        enable_rag: bool | None = None,
    ) -> None:
        self.config = config or load_config()
        self.client = client or create_llm_client(self.config)
        self.preset = preset or self.config.pipeline.preset
        self.tools = [t.strip().lower() for t in (tools or self.config.pipeline.tools)]
        self.use_cache = self.config.cache.enabled if use_cache is None else use_cache
        self.enable_rag = self.config.pipeline.enable_rag if enable_rag is None else enable_rag

        self.slicer = CodeSlicer()
        self.cache = CacheManager(
            cache_dir=self.config.cache.cache_dir,
            enabled=self.use_cache,
            ttl_hours=self.config.cache.ttl_hours,
        )

    def _build_params(self) -> dict[str, Any]:
        overrides: dict[str, Any] = {}
        if self.preset in ("v4", "v4_ci", "v4_rag"):
            overrides["llm"] = {"enable_rag": self.enable_rag}
        return get_params(self.preset, overrides or None)

    def audit_code(
        self,
        code: str,
        language: str = "c",
        *,
        file_label: str = "<snippet>",
        on_stage: StageCallback | None = None,
    ) -> AuditReport:
        """Audit an in-memory source code string."""
        slices = self.slicer.slice_code(
            code,
            language,
            enable_dataflow=self.config.scanner.enable_dataflow,
            enable_sanitization=self.config.scanner.enable_sanitization,
        )
        for slc in slices:
            slc["file"] = file_label
        if on_stage:
            on_stage(
                "codeslicer",
                {
                    "slices": len(slices),
                    "sinks": [s.get("sink_type") for s in slices if s.get("sink_type")],
                },
            )

        return self._run_slices(slices, target=file_label, total_files=1, on_stage=on_stage)

    def audit_path(
        self,
        target_path: str | Path,
        *,
        run_sca: bool = False,
        on_stage: StageCallback | None = None,
    ) -> AuditReport:
        """Audit a single source file or recursively audit a project directory."""
        path = Path(target_path)
        if not path.exists():
            raise FileNotFoundError(f"Target path does not exist: {path}")

        files = list(find_source_files(path, self.config.scanner.supported_languages))
        all_slices: list[dict[str, Any]] = []
        for fpath in files:
            lang = detect_language(fpath)
            if not lang:
                continue
            text = fpath.read_text(encoding="utf-8-sig", errors="ignore")
            file_slices = self.slicer.slice_code(
                text,
                lang,
                enable_dataflow=self.config.scanner.enable_dataflow,
                enable_sanitization=self.config.scanner.enable_sanitization,
            )
            for slc in file_slices:
                slc["file"] = str(fpath)
            all_slices.extend(file_slices)

        report = self._run_slices(
            all_slices,
            target=str(path),
            total_files=len(files),
            on_stage=on_stage,
        )

        if run_sca:
            sca_scanner = SCAScanner(cache_dir=self.config.cache.cache_dir)
            raw_sca = sca_scanner.scan(path)
            report.sca_vulnerabilities = [SCAVulnerability.model_validate(item) for item in raw_sca]

        return report

    def _run_slices(
        self,
        slices: list[dict[str, Any]],
        *,
        target: str,
        total_files: int,
        on_stage: StageCallback | None,
    ) -> AuditReport:
        params = self._build_params()
        snippets = [(s.get("code", ""), s.get("language", "c")) for s in slices]

        codeql_batch: list[list[dict[str, Any]]] | None = None
        semgrep_batch: list[list[dict[str, Any]]] | None = None
        if "codeql" in self.tools and slices:
            codeql_batch = run_codeql_batch(snippets)
        if "semgrep" in self.tools and slices:
            semgrep_batch = run_semgrep_batch(snippets)

        findings: list[FindingResult] = []
        total_usage = LLMUsage()

        for idx, slc in enumerate(slices):
            cql_f = codeql_batch[idx] if codeql_batch is not None else None
            sg_f = semgrep_batch[idx] if semgrep_batch is not None else None
            raw = run_pipeline(
                slc,
                self.client,
                params,
                cache=self.cache,
                use_cache=self.use_cache,
                codeql_findings=cql_f,
                semgrep_findings=sg_f,
                on_stage=on_stage,
            )
            finding = self._to_finding(raw)
            findings.append(finding)
            total_usage.calls += finding.usage.calls
            total_usage.prompt_tokens += finding.usage.prompt_tokens
            total_usage.completion_tokens += finding.usage.completion_tokens
            total_usage.total_tokens += finding.usage.total_tokens
            total_usage.latency_ms = round(total_usage.latency_ms + finding.usage.latency_ms, 2)

        vuln_count = sum(1 for f in findings if f.final_verdict == "vuln")
        return AuditReport(
            target=target,
            preset=self.preset,
            model=getattr(self.client, "model", ""),
            total_files=total_files,
            total_slices=len(slices),
            vulnerable_count=vuln_count,
            safe_count=len(findings) - vuln_count,
            findings=findings,
            total_usage=total_usage,
        )

    @staticmethod
    def _to_finding(raw: dict[str, Any]) -> FindingResult:
        cl_raw = raw.get("checklist")
        checklist = ChecklistResult.model_validate(cl_raw) if isinstance(cl_raw, dict) else None
        usage = LLMUsage.model_validate(raw.get("_usage", {"calls": raw.get("_llm_calls", 0)}))

        trace = {
            "static_decision": raw.get("_static_decision"),
            "window_suggestion": raw.get("_window_suggestion"),
            "tool_report": raw.get("_tool_report_summary"),
            "agent1": raw.get("_agent1_parsed"),
            "agent2": raw.get("_agent2_raw"),
            "agent3": raw.get("_agent3_raw"),
            "arbitrator": raw.get("_arbitrator_raw"),
            "calibration_note": raw.get("_calibration_note", ""),
        }
        line_nums = [
            int(x) for x in raw.get("line_numbers", []) if isinstance(x, int) or str(x).isdigit()
        ]
        return FindingResult(
            file=str(raw.get("file", "<snippet>")),
            function_name=str(raw.get("function_name", "unknown")),
            language=str(raw.get("language", "c")),
            line_start=int(raw.get("line_start", 1)),
            line_end=int(raw.get("line_end", 1)),
            sink_type=raw.get("sink_type"),
            sink_category=str(raw.get("sink_category", "generic")),
            risk_level=str(raw.get("risk_level", "medium")),
            final_verdict=str(raw.get("final_verdict", "safe")),
            final_method=str(raw.get("final_method", "")),
            final_confidence=float(raw.get("final_confidence", 0.0)),
            cwe_id=str(raw.get("vulnerability_type", "")),
            line_numbers=line_nums,
            reasoning=str(raw.get("llm_reasoning", "")),
            remediation=str(raw.get("remediation", "")),
            checklist=checklist,
            agent_trace=trace,
            quality_warnings=list(raw.get("_quality_warnings", [])),
            cache_hit=bool(raw.get("_cache_hit", False)),
            usage=usage,
        )
