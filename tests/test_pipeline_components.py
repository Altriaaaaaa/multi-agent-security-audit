"""Unit tests for code windows, tool aggregator, and post-processing chain."""

from __future__ import annotations

import json

from vuln_audit.llm.base import BaseLLMClient
from vuln_audit.pipeline.code_window import create_code_window
from vuln_audit.pipeline.post_processor import (
    ConfidenceCalibrator,
    ConflictArbitrator,
    OutputQualityChecker,
)
from vuln_audit.scanner.tool_aggregator import aggregate


class _StubArbClient(BaseLLMClient):
    model = "stub"

    def check_health(self) -> bool:
        return True

    def generate(self, prompt: str, **kwargs) -> str:
        return json.dumps(
            {
                "winner": "agent3",
                "final_verdict": "vuln",
                "confidence": 0.88,
                "reasoning": "Agent3 found NULL deref outside Agent2 window.",
            }
        )


def test_code_window_modes() -> None:
    code = "\n".join(f"line_{i}();" for i in range(1, 51))
    slc = {"code": code, "code_patterns": [{"source": "codeql", "line": 25}]}

    assert len(create_code_window({"mode": "simple", "simple_max_chars": 30}).extract(slc)) == 30
    assert create_code_window({"mode": "full"}).extract(slc) == code

    iris_out = create_code_window({"mode": "iris", "iris_window_lines": 2}).extract(slc)
    assert "line_25();" in iris_out
    assert "focus line 25" in iris_out

    dyn_silent = create_code_window({"mode": "dynamic"}).extract({"code": code, "code_patterns": []})
    assert dyn_silent == code


def test_tool_aggregator_consensus_and_blind_spots() -> None:
    slc = {"sink_type": "memcpy", "sink_category": "buffer_overflow", "risk_level": "high", "line_start": 5}
    report_single = aggregate(slc, "c")
    assert report_single["consensus"]["level"] == "low"
    assert "logic_flaws" in report_single["blind_spots"]

    report_high = aggregate(
        slc,
        "c",
        codeql_findings=[{"rule": "buffer_overflow", "line": 5, "message": "unchecked memcpy"}],
    )
    assert report_high["consensus"]["level"] == "high"
    assert "codeql" in report_high["tools_run"]


def test_post_processor_arbitration_calibration_and_quality() -> None:
    arb = ConflictArbitrator(_StubArbClient(), {})
    res = {
        "final_verdict": "vuln",
        "final_method": "tool_aware_a2_false_positive_a3_blind_spot",
        "final_confidence": 0.85,
        "llm_reasoning": "A2 said safe. [A3 BLIND SPOT: Outside memcpy, NULL deref on malloc]",
        "_agent2_raw": {"verdict": "false_positive", "confidence": 0.9, "reasoning": "memcpy uses sizeof"},
        "_agent3_raw": {
            "has_vulnerability": True,
            "cwe_type": "CWE-476",
            "confidence": 0.85,
            "reasoning": "Outside memcpy focus, NULL deref on malloc",
        },
        "_llm_calls": 3,
    }
    after_arb = arb.process(res, {}, {})
    assert after_arb["final_verdict"] == "vuln"
    assert after_arb["final_method"].endswith("_arbitrated")
    assert after_arb["_llm_calls"] == 4

    cal = ConfidenceCalibrator()
    after_cal = cal.process(after_arb, {}, {})
    assert after_cal["final_verdict"] == "vuln"
    # When ConflictArbitrator already decided, ConfidenceCalibrator must not revert it
    after_arb_low = dict(after_arb)
    after_arb_low["_agent3_raw"] = {"has_vulnerability": True, "confidence": 0.78, "reasoning": "UAF=YES"}
    assert cal.process(after_arb_low, {}, {})["final_verdict"] == "vuln"

    qc = OutputQualityChecker()
    empty_res = qc.process({"final_verdict": "vuln", "final_confidence": 0.99, "llm_reasoning": ""}, {}, {})
    assert "vuln_verdict_without_reasoning" in empty_res["_quality_warnings"]
    assert empty_res["final_confidence"] <= 0.40
