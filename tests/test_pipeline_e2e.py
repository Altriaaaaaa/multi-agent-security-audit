"""End-to-end offline tests for V4 pipeline, AuditEngine, caching, and SARIF/MD export."""

from __future__ import annotations

import json
from pathlib import Path

from vuln_audit.config import AppConfig, CacheSettings
from vuln_audit.engine import AuditEngine
from vuln_audit.llm.base import BaseLLMClient
from vuln_audit.reporting.formatters import format_json, format_markdown, format_sarif


class _FakeV4Client(BaseLLMClient):
    model = "fake-v4-model"

    def __init__(self) -> None:
        self.calls = 0

    def get_usage_snapshot(self):
        return {
            "calls": self.calls,
            "prompt_tokens": self.calls * 100,
            "completion_tokens": self.calls * 40,
            "total_tokens": self.calls * 140,
            "latency_ms": float(self.calls * 10),
        }

    def check_health(self) -> bool:
        return True

    def generate(self, prompt: str, **kwargs) -> str:
        self.calls += 1
        if "static analysis tool integrator" in prompt:
            if "Sink: none" in prompt:
                return json.dumps(
                    {
                        "initial_verdict": "suspicious",
                        "confidence": 0.6,
                        "window_suggestion": "full",
                        "blind_spot_risk": "high",
                        "reasoning": "A1-router: no sink, scan full checklist.",
                    }
                )
            return json.dumps(
                {
                    "initial_verdict": "suspicious",
                    "confidence": 0.8,
                    "window_suggestion": "medium",
                    "blind_spot_risk": "high",
                    "reasoning": "A1-router: verify memcpy and keep A3 active.",
                }
            )
        if "vulnerability analysis arbiter" in prompt:
            return json.dumps(
                {
                    "winner": "agent3",
                    "final_verdict": "vuln",
                    "confidence": 0.87,
                    "reasoning": "A3 found concrete NULL deref outside A2 window.",
                }
            )
        if "blind-spot scanner" in prompt:
            return json.dumps(
                {
                    "has_vulnerability": True,
                    "cwe_type": "CWE-476",
                    "confidence": 0.86,
                    "line_numbers": [6],
                    "reasoning": "UAF=NO INT=NO BOUND=NO RACE=NO ERR=YES LOGIC=NO | Outside sink, missing NULL check.",
                    "remediation": "Check pointer for NULL before dereferencing.",
                }
            )
        if "CHECK EACH CATEGORY" in prompt:
            return json.dumps(
                {
                    "verdict": "vulnerable",
                    "confidence": 0.9,
                    "cwe_type": "CWE-416",
                    "line_numbers": [5],
                    "reasoning": "UAF=YES INT=NO BOUND=NO RACE=NO ERR=NO LOGIC=NO | Use after free on ptr.",
                    "remediation": "Do not dereference ptr after free().",
                }
            )
        # Agent2 focused sink verifier returns false_positive to exercise A3 overturn + arbitration
        return json.dumps(
            {
                "verdict": "safe",
                "confidence": 0.9,
                "reasoning": "A2-verifier: memcpy size is fixed compile-time sizeof(struct).",
            }
        )


def test_v4_sink_path_overturn_reasoning_and_cache(tmp_path: Path) -> None:
    cfg = AppConfig(cache=CacheSettings(enabled=True, cache_dir=str(tmp_path / "cache")))
    client = _FakeV4Client()
    engine = AuditEngine(config=cfg, client=client, preset="v4")

    code = """
#include <string.h>
void parse(const int *src, int *dst) {
    memcpy(dst, src, sizeof(int));
    int *p = 0;
    *p = 1;
}
"""
    report1 = engine.audit_code(code, language="c", file_label="parse.c")
    assert report1.vulnerable_count == 1
    finding = report1.findings[0]
    assert finding.final_verdict == "vuln"
    assert finding.cwe_id == "CWE-476"
    # Reasoning must come from Agent2 + Agent3 + Arbitrator, NOT only Agent1
    assert "A2-verifier" in finding.reasoning
    assert "A3 BLIND SPOT" in finding.reasoning
    assert "ARBITRATOR" in finding.reasoning
    assert finding.checklist is not None
    assert finding.checklist.error_paths == "YES"
    calls_first_run = client.calls
    assert calls_first_run == 4  # A1 + A2 + A3 + Arbitrator

    # Second identical call should hit JSON cache with 0 additional LLM calls
    report2 = engine.audit_code(code, language="c", file_label="parse.c")
    assert report2.findings[0].cache_hit is True
    assert client.calls == calls_first_run

    # Verify SARIF 2.1.0 & Markdown formatters
    sarif = json.loads(format_sarif(report1))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["ruleId"] == "CWE-476"

    md = format_markdown(report1)
    assert "CWE-476" in md and "VULN" in md
    assert json.loads(format_json(report1))["vulnerable_count"] == 1


def test_v4_no_sink_checklist_path(tmp_path: Path) -> None:
    cfg = AppConfig(cache=CacheSettings(enabled=False, cache_dir=str(tmp_path / "cache")))
    client = _FakeV4Client()
    engine = AuditEngine(config=cfg, client=client, preset="v4", use_cache=False)

    code = """
void uaf_demo(int *p, int flag) {
    if (flag) { /* freed elsewhere */ }
    int x = *p;
}
"""
    report = engine.audit_code(code, language="c", file_label="uaf.c")
    assert report.vulnerable_count == 1
    f = report.findings[0]
    assert f.sink_type is None
    assert f.cwe_id == "CWE-416"
    assert f.checklist is not None
    assert f.checklist.memory == "YES"
    assert client.calls == 1  # A1 deterministically bypassed on no-sink -> direct A2 full checklist


def test_v4_a1_bypass_can_be_disabled() -> None:
    from vuln_audit.pipeline.orchestrator import get_params, run_pipeline
    from vuln_audit.scanner.code_slicer import CodeSlicer

    code = "void uaf_demo(int *p) { int x = *p; }"
    sl = CodeSlicer().slice_code(code, "c")[0]
    client = _FakeV4Client()
    params = get_params("v4", {"llm": {"a1_bypass_no_sink": False}})
    res = run_pipeline(sl, client, params, use_cache=False)
    assert res["final_verdict"] == "vuln"
    assert client.calls == 2  # Legacy A1 + A2 full checklist when bypass disabled


def test_v4_ci_preset_skips_agent3(tmp_path: Path) -> None:
    cfg = AppConfig(cache=CacheSettings(enabled=False, cache_dir=str(tmp_path / "cache")))
    client = _FakeV4Client()
    engine = AuditEngine(config=cfg, client=client, preset="v4_ci", use_cache=False)

    code = """
void safe_copy_with_null_bug(const char *src, char *out) {
    char dst[32];
    memcpy(dst, src, sizeof(dst) - 1);
    *out = dst[0];
}
"""
    report = engine.audit_code(code, language="c", file_label="parse.c")
    assert report.vulnerable_count == 0
    assert client.calls == 2  # A1 + A2 only; Agent 3 & Arbitrator skipped in CI gate mode
