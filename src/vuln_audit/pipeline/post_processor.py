"""Post-processing chain: ConflictArbitrator, ConfidenceCalibrator, OutputQualityChecker."""

from __future__ import annotations

from typing import Any

from vuln_audit.llm.json_parser import parse_json
from vuln_audit.pipeline.prompts import ARBITRATOR_PROMPT
from vuln_audit.utils.logger import setup_logger

logger = setup_logger()


class NoOpPostProcessor:
    def process(self, result: dict[str, Any], slice_data: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        return result


class ConflictArbitrator:
    """Resolve Agent2 vs Agent3 disagreements via one lightweight LLM call (reasoning-only)."""

    def __init__(self, client: Any, params: dict[str, Any]):
        self.client = client
        self.temperature = float(params.get("arbitrator_temperature", 0.0))
        self.max_tokens = int(params.get("arbitrator_max_tokens", 512))

    def process(self, result: dict[str, Any], slice_data: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        a2 = result.get("_agent2_raw", {})
        a3 = result.get("_agent3_raw", {})
        if not a2 or not a3:
            return result

        a2_vuln = self._to_bool(a2)
        a3_vuln = self._to_bool(a3)
        if a2_vuln is None or a3_vuln is None or a2_vuln == a3_vuln:
            return result

        logger.info(
            "Conflict detected: A2=%s vs A3=%s",
            "vuln" if a2_vuln else "safe",
            "vuln" if a3_vuln else "safe",
        )

        prompt = ARBITRATOR_PROMPT.format(
            a2_verdict="vuln" if a2_vuln else "safe",
            a2_confidence=a2.get("confidence", "unknown"),
            a2_reasoning=a2.get("reasoning", a2.get("llm_reasoning", "none")),
            a3_verdict="vuln" if a3_vuln else "safe",
            a3_confidence=a3.get("confidence", "unknown"),
            a3_reasoning=a3.get("reasoning", a3.get("llm_reasoning", "none")),
        )

        try:
            resp = self.client.generate(
                prompt, temperature=self.temperature, max_tokens=self.max_tokens
            )
            result["_llm_calls"] = int(result.get("_llm_calls", 0)) + 1
            arb = parse_json(resp, mode="robust")
            if arb:
                result["final_verdict"] = arb.get("final_verdict", result["final_verdict"])
                result["final_confidence"] = float(arb.get("confidence", result["final_confidence"]))
                result["final_method"] = f"{result.get('final_method', '')}_arbitrated"
                arb_reason = arb.get("reasoning", "")
                if arb_reason:
                    base = result.get("llm_reasoning", "")
                    result["llm_reasoning"] = f"{base} [ARBITRATOR: {arb_reason}]".strip()
                result["_arbitrator_raw"] = arb
        except Exception as exc:
            logger.warning("ConflictArbitrator failed: %s", exc)

        return result

    @staticmethod
    def _to_bool(agent_result: dict[str, Any]) -> bool | None:
        v = str(agent_result.get("verdict", "")).lower()
        if v in ("vulnerable", "confirmed_vuln", "vuln"):
            return True
        if v in ("safe", "false_positive"):
            return False
        if agent_result.get("has_vulnerability") is True:
            return True
        if agent_result.get("has_vulnerability") is False:
            return False
        return None


class ConfidenceCalibrator:
    """Zero-LLM-cost rule-based confidence calibration across A2/A3 and static consensus."""

    A3_OVERTURN_THRESHOLD = 0.70
    A3_OVERLAP_THRESHOLD = 0.85

    def process(self, result: dict[str, Any], slice_data: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        fc = float(result.get("final_confidence", 0.5))
        fv = result.get("final_verdict", "")
        a2 = result.get("_agent2_raw", {})
        a3 = result.get("_agent3_raw", {})
        notes: list[str] = []

        if a3 and not result.get("_arbitrator_raw"):
            a3_has_vuln = bool(a3.get("has_vulnerability", False))
            a3_conf = float(a3.get("confidence", 0.5))
            is_independent = self._different_finding(a2, a3)

            if a3_has_vuln and fv == "vuln":
                if is_independent:
                    if a3_conf < self.A3_OVERTURN_THRESHOLD:
                        result["final_verdict"] = "safe"
                        fc = max(fc - 0.05, 0.30)
                        notes.append("A3_blind_spot_weak_reverted")
                    else:
                        fc = min(fc + 0.10, 0.98)
                        notes.append("A3_blind_spot_independent")
                else:
                    if a3_conf < self.A3_OVERLAP_THRESHOLD:
                        result["final_verdict"] = "safe"
                        fc = max(fc - 0.10, 0.25)
                        notes.append("A3_overlap_weak_reverted")
                    else:
                        fc = a3_conf
                        notes.append("A3_overlap_strong_accepted")
            elif a3_has_vuln and fv == "safe":
                fc = max(fc - 0.05, 0.35)
                notes.append("A3_finding_weak_no_overturn")
        elif not a3 and fv == "vuln" and a2:
            notes.append("A3_skipped_A2_confident")

        reasoning = str(result.get("llm_reasoning", ""))
        if reasoning:
            low = reasoning.lower()
            if any(w in low for w in ("might", "could be", "possibly", "may be")) and "concrete" not in low:
                fc = max(fc - 0.10, 0.25)
                notes.append("vague_reasoning")
            if len(reasoning) < 20:
                fc = max(fc - 0.15, 0.20)
                notes.append("short_reasoning")

        patterns = slice_data.get("code_patterns", [])
        if patterns and len(patterns) >= 2 and fv == "vuln":
            fc = min(fc + 0.05, 0.95)
            notes.append("tool_consensus")

        result["final_confidence"] = round(max(0.0, min(1.0, fc)), 4)
        if notes:
            result["_calibration_note"] = ",".join(notes)
        return result

    @staticmethod
    def _different_finding(a2: dict[str, Any], a3: dict[str, Any]) -> bool:
        a2_reason = str(a2.get("reasoning") or a2.get("llm_reasoning") or "").lower()
        a3_reason = str(a3.get("reasoning") or a3.get("llm_reasoning") or "").lower()
        a2_cwe = str(a2.get("cwe_type") or a2.get("cwe_id") or "")
        a3_cwe = str(a3.get("cwe_type") or a3.get("cwe_id") or "")
        if a2_cwe and a3_cwe and a2_cwe != a3_cwe:
            return True
        blind_words = ("outside", "additional", "blind", "elsewhere", "further", "another", "also found")
        return any(w in a3_reason for w in blind_words) and a3_reason != a2_reason[:50]


class OutputQualityChecker:
    """Zero-LLM-cost sanity guard against empty reasoning or overconfident anomalies."""

    def process(self, result: dict[str, Any], slice_data: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        warnings = list(result.get("_quality_warnings", []))
        reasoning = str(result.get("llm_reasoning", ""))
        fc = float(result.get("final_confidence", 0.5))

        if result.get("final_verdict") == "vuln" and len(reasoning.strip()) < 10:
            warnings.append("vuln_verdict_without_reasoning")
            fc = min(fc, 0.40)

        if fc > 0.95 and len(reasoning.strip()) < 50:
            warnings.append("overconfident_short_reasoning")
            fc = 0.85

        a2 = result.get("_agent2_raw", {})
        if (
            result.get("final_verdict") == "vuln"
            and a2.get("verdict") == "false_positive"
            and not result.get("_agent3_raw")
        ):
            warnings.append("vuln_despite_a2_safe_no_a3")

        result["final_confidence"] = round(max(0.0, min(1.0, fc)), 4)
        result["_quality_warnings"] = warnings
        return result


class ChainedPostProcessor:
    def __init__(self, processors: list[Any]):
        self.processors = processors

    def process(self, result: dict[str, Any], slice_data: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        for proc in self.processors:
            result = proc.process(result, slice_data, params)
        return result


def create_post_processor(client: Any, params: dict[str, Any]):
    processors: list[Any] = []
    if params.get("enable_conflict_arbitration") and client is not None:
        processors.append(ConflictArbitrator(client, params))
    if params.get("enable_confidence_calibration", True):
        processors.append(ConfidenceCalibrator())
    if params.get("enable_quality_check", True):
        processors.append(OutputQualityChecker())

    if not processors:
        return NoOpPostProcessor()
    if len(processors) == 1:
        return processors[0]
    return ChainedPostProcessor(processors)
