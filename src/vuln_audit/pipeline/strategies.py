"""Pluggable LLM call strategies: ToolAwareChain (V4), SinglePass, AgentChain, MultiTempVoting."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

from vuln_audit.llm.json_parser import parse_checklist_reasoning, parse_json
from vuln_audit.pipeline.prompts import (
    BLIND_SPOT_PROMPT,
    CWE_COT_PROMPTS,
    FULL_SCAN_PROMPT,
    SINGLE_PASS_PROMPT,
    TOOL_INTEGRATOR_PROMPT,
    VERIFIER_PROMPT,
    VERIFIER_PROMPT_V2,
    VERIFIER_PROMPT_V3,
    VERIFIER_PROMPT_V4,
)
from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

StageCallback = Callable[[str, dict[str, Any]], None]


def build_context(slice_data: dict[str, Any]) -> dict[str, Any]:
    """Build normalized static context dict from a CodeSlicer slice."""
    code_patterns = slice_data.get("code_patterns", [])
    sank_raw = slice_data.get("sanitization_detail", "")
    return {
        "function": slice_data.get("slicer_func_name") or slice_data.get("function_name", "?"),
        "sink": slice_data.get("sink_type") or "none",
        "category": slice_data.get("sink_category", "generic"),
        "sources": slice_data.get("source_var") or "unknown",
        "sanitizers": [s.strip() for s in sank_raw.split(";") if s.strip()] if sank_raw else [],
        "dataflow": slice_data.get("dataflow_path") or "?",
        "language": slice_data.get("language", "c"),
        "code_patterns": [
            {"type": p.get("type", p.get("rule", "")), "desc": p.get("description", p.get("message", ""))}
            for p in code_patterns
        ],
    }


def _generic_screen_prompt(context: dict[str, Any]) -> str:
    return (
        f"Analyze this code for security issues.\n\n"
        f"CODE:\n```{context.get('language', 'c')}\n"
        f"{context.get('code_keyline', context.get('code', '')[:1500])}\n```\n"
        f"Sink: {context['sink']} ({context['category']})\n"
        f"Source: {context['sources']}\n"
        f"Sanitizers: {context['sanitizers']}\n"
        f"Dataflow: {context.get('dataflow', '?')}\n\n"
        f"When in doubt, flag as suspicious.\n"
        f'Return raw JSON: {{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"short"}}'
    )


def agent1_screen(client: Any, context: dict[str, Any], params: dict[str, Any]) -> dict[str, Any] | None:
    category = context.get("category", "")
    template = CWE_COT_PROMPTS.get(category)
    if not template:
        prompt = _generic_screen_prompt(context)
    else:
        sank_list = context.get("sanitizers", [])
        prompt = template.format(
            sources=context.get("sources", "unknown"),
            sanitizers=", ".join(sank_list) if sank_list else "none detected",
            code_keyline=context.get("code_keyline", "N/A"),
            dataflow=context.get("dataflow", "?"),
            language=context.get("language", "c"),
        )
    try:
        response = client.generate(
            prompt,
            system="Be concise. Return ONLY raw JSON.",
            temperature=params.get("agent1_temperature", 0.0),
            max_tokens=params.get("agent1_max_tokens", 2048),
        )
        return parse_json(response, params.get("json_parser", "robust"))
    except Exception as exc:
        logger.warning("Agent1 screen failed: %s", exc)
        return None


def agent2_verify(
    client: Any,
    context: dict[str, Any],
    agent1_result: dict[str, Any],
    params: dict[str, Any],
) -> dict[str, Any]:
    code_keyline = context.get("code_keyline") or context.get("code", "")[:500] or "N/A"
    sank = ", ".join(context.get("sanitizers", [])) or "none"
    bias = params.get("agent2_bias", "confirm_it")

    if bias == "precision":
        template = VERIFIER_PROMPT_V3
    elif bias == "flag_it":
        template = VERIFIER_PROMPT
    elif bias == "confirm_it":
        template = VERIFIER_PROMPT_V4
    else:
        template = VERIFIER_PROMPT_V2

    prompt = template.format(
        category=context.get("category", "unknown"),
        reasoning=agent1_result.get("verification_focus") or agent1_result.get("reasoning", ""),
        sink=context.get("sink", "?"),
        sources=context.get("sources", "?"),
        sanitizers=sank,
        dataflow=context.get("dataflow", "?"),
        language=context.get("language", "c"),
        code_keyline=code_keyline,
    )

    try:
        resp = client.generate(
            prompt,
            temperature=params.get("agent2_temperature", 0.1),
            max_tokens=params.get("agent2_max_tokens", 1024),
        )
        parsed = parse_json(resp, params.get("json_parser", "robust"))
        if parsed:
            verdict = str(parsed.get("verdict", "safe")).lower()
            return {
                "verdict": "confirmed_vuln" if verdict in ("vulnerable", "vuln") else "false_positive",
                "confidence": float(parsed.get("confidence", 0.5)),
                "cwe_type": str(parsed.get("cwe_type", "")),
                "line_numbers": parsed.get("line_numbers", []),
                "reasoning": str(parsed.get("reasoning", "")),
                "remediation": str(parsed.get("remediation", "")),
            }
    except Exception as exc:
        logger.warning("Agent2 verify failed: %s", exc)

    return {"verdict": "uncertain", "confidence": 0.4, "reasoning": "Agent2 verification failed or unparseable."}


def agent1_integrate(client: Any, tool_report: dict[str, Any], params: dict[str, Any]) -> dict[str, Any] | None:
    """Agent1 (V4): reads structured static tool report only — never source code."""
    findings_lines = [
        f"  [{f['tool']}] {f['type']} @ line {f.get('line', '?')}: {str(f.get('message', ''))[:120]}"
        for f in tool_report.get("findings", [])
    ]
    findings_summary = "\n".join(findings_lines) if findings_lines else "  (no findings)"
    blind_spots = tool_report.get("blind_spots") or ["(all major categories covered)"]

    prompt = TOOL_INTEGRATOR_PROMPT.format(
        language=tool_report.get("language", "c"),
        code_len=tool_report.get("_code_len", "?"),
        func_name=tool_report.get("_func_name", "?"),
        sink=tool_report.get("sink", "none"),
        sink_category=tool_report.get("sink_category", "generic"),
        risk_level=tool_report.get("risk_level", "low"),
        sanitization=(
            f"yes — {tool_report.get('sanitization_detail', '')}"
            if tool_report.get("has_sanitization")
            else "none detected"
        ),
        sources=tool_report.get("_sources", "unknown"),
        dataflow=tool_report.get("_dataflow", "?"),
        findings_summary=findings_summary,
        consensus_level=tool_report.get("consensus", {}).get("level", "no_signal"),
        consensus_detail=tool_report.get("consensus", {}).get("detail", ""),
        tools_run=", ".join(tool_report.get("tools_run", ["codeslicer"])),
        tools_failed=", ".join(tool_report.get("tools_failed", [])) or "none",
        blind_spots=", ".join(blind_spots),
    )

    try:
        response = client.generate(
            prompt,
            temperature=params.get("agent1_temperature", 0.0),
            max_tokens=params.get("agent1_max_tokens", 1024),
        )
        return parse_json(response, params.get("json_parser", "robust"))
    except Exception as exc:
        logger.warning("Agent1 tool integrator failed: %s", exc)
        return None


def agent3_blind_spot(
    client: Any,
    slice_data: dict[str, Any],
    a2_result: dict[str, Any],
    a2_focus: str,
    params: dict[str, Any],
    rag_context: str = "",
) -> dict[str, Any] | None:
    """Agent3: blind-spot checklist scanner (only reports findings, never asserts safe)."""
    code = slice_data.get("code", "")
    lang = slice_data.get("language", "c")
    a2_verdict = a2_result.get("verdict", "unknown") if isinstance(a2_result, dict) else "unknown"
    if isinstance(a2_result, dict) and a2_result.get("has_vulnerability") is True:
        a2_verdict = "vulnerable"

    rag_section = (
        f"## Known Vulnerability Patterns (RAG)\nRelevant real-world CVEs:\n{rag_context}\n"
        if rag_context
        else ""
    )

    prompt = BLIND_SPOT_PROMPT.format(
        a2_focus=str(a2_focus)[:200],
        a2_verdict=a2_verdict,
        rag_section=rag_section,
        language=lang,
        code=code,
    )

    try:
        resp = client.generate(
            prompt,
            temperature=params.get("agent3_temperature", 0.1),
            max_tokens=params.get("agent3_max_tokens", 768),
        )
        parsed = parse_json(resp, params.get("json_parser", "robust"))
        if not parsed or parsed.get("no_findings"):
            return None
        if parsed.get("has_vulnerability"):
            return parsed
        return None
    except Exception as exc:
        logger.warning("Agent3 blind-spot scanner failed: %s", exc)
        return None


class SinglePassStrategy:
    """Fast single-call structured audit strategy."""

    def __init__(self, client: Any, params: dict[str, Any]):
        self.client = client
        self.params = params
        self.llm_calls = 0

    def analyze(
        self,
        slice_data: dict[str, Any],
        context: dict[str, Any],
        code_window: str,
        on_stage: StageCallback | None = None,
    ) -> dict[str, Any]:
        prompt = SINGLE_PASS_PROMPT.format(
            code=code_window,
            language=slice_data.get("language", "c"),
            sinks=slice_data.get("sink_type") or "none",
            sources=slice_data.get("source_var") or "unknown",
            dataflow=slice_data.get("dataflow_path") or "?",
            sanitizers=slice_data.get("sanitization_detail") or "none",
            risk_level=slice_data.get("risk_level", "medium"),
            category=slice_data.get("sink_category", "generic"),
        )
        result: dict[str, Any] = {}
        try:
            resp = self.client.generate(
                prompt,
                system="You are a precise security auditor. Return ONLY raw JSON.",
                temperature=self.params.get("single_pass_temperature", 0.1),
                max_tokens=self.params.get("single_pass_max_tokens", 1536),
            )
            self.llm_calls = 1
            parsed = parse_json(resp, self.params.get("json_parser", "robust"))
            result["_agent1_raw"] = parsed
            result["_agent1_parsed"] = parsed
            if on_stage:
                on_stage("single_pass", parsed or {})
            if parsed:
                result["final_verdict"] = "vuln" if parsed.get("has_vulnerability") else "safe"
                result["final_method"] = "llm_single_pass"
                result["final_confidence"] = float(parsed.get("confidence", 0.5))
                result["vulnerability_type"] = str(parsed.get("cwe_type", ""))
                result["llm_reasoning"] = str(parsed.get("reasoning", ""))
                result["line_numbers"] = parsed.get("line_numbers", [])
                result["remediation"] = str(parsed.get("remediation", ""))
                return result
        except Exception as exc:
            logger.warning("SinglePassStrategy failed: %s", exc)

        result["final_verdict"] = "vuln"
        result["final_method"] = "llm_parse_failure"
        result["final_confidence"] = 0.3
        result["llm_reasoning"] = "Failed to parse structured JSON response."
        return result


class AgentChainStrategy:
    """V1 baseline: Agent1 CWE screen → Agent2 verify → optional Agent3 blind-spot."""

    def __init__(self, client: Any, params: dict[str, Any]):
        self.client = client
        self.params = params
        self.llm_calls = 0

    def analyze(
        self,
        slice_data: dict[str, Any],
        context: dict[str, Any],
        code_window: str,
        on_stage: StageCallback | None = None,
    ) -> dict[str, Any]:
        context["code_keyline"] = code_window
        context["code"] = slice_data.get("code", "")
        result: dict[str, Any] = {}

        a1 = agent1_screen(self.client, context, self.params)
        self.llm_calls += 1
        result["_agent1_raw"] = a1
        result["_agent1_parsed"] = a1
        if on_stage:
            on_stage("agent1", a1 or {})

        if not a1:
            return {**result, "final_verdict": "vuln", "final_method": "llm_parse_failure", "final_confidence": 0.3}

        if a1.get("verdict") != "suspicious":
            return {
                **result,
                "final_verdict": "safe",
                "final_method": "llm_agent1_screened",
                "final_confidence": float(a1.get("confidence", 0.5)),
                "llm_reasoning": str(a1.get("reasoning", "")),
            }

        if not self.params.get("agent2_enabled", True):
            return {
                **result,
                "final_verdict": "vuln",
                "final_method": "llm_agent1_only",
                "final_confidence": float(a1.get("confidence", 0.5)),
                "llm_reasoning": str(a1.get("reasoning", "")),
            }

        a2 = agent2_verify(self.client, context, a1, self.params)
        self.llm_calls += 1
        result["_agent2_raw"] = a2
        if on_stage:
            on_stage("agent2", a2)

        reasoning = str(a2.get("reasoning") or a1.get("reasoning", ""))
        result["vulnerability_type"] = str(a2.get("cwe_type", ""))
        result["remediation"] = str(a2.get("remediation", ""))
        result["line_numbers"] = a2.get("line_numbers", [])

        if a2["verdict"] == "false_positive":
            result.update(
                final_verdict="safe",
                final_method="llm_agent2_false_positive",
                final_confidence=float(a2.get("confidence", 0.4)),
                llm_reasoning=reasoning,
            )
            if self.params.get("agent3_enabled", False):
                self._run_a3(slice_data, result, a2, code_window, on_stage)
            return result

        if a2["verdict"] == "uncertain":
            result.update(
                final_verdict="vuln",
                final_method="llm_agent2_uncertain",
                final_confidence=0.5,
                llm_reasoning=reasoning,
            )
            if self.params.get("agent3_enabled", False):
                self._run_a3(slice_data, result, a2, code_window, on_stage)
            return result

        result.update(
            final_verdict="vuln",
            final_method="llm_full_pipeline",
            final_confidence=float(a2.get("confidence", 0.8)),
            llm_reasoning=reasoning,
        )
        return result

    def _run_a3(
        self,
        slice_data: dict[str, Any],
        result: dict[str, Any],
        a2: dict[str, Any],
        code_window: str,
        on_stage: StageCallback | None,
    ) -> None:
        a3 = agent3_blind_spot(self.client, slice_data, a2, code_window, self.params)
        self.llm_calls += 1
        if on_stage:
            on_stage("agent3", a3 or {"no_findings": True})
        if a3 is None:
            return
        result["_agent3_raw"] = a3
        a3_conf = float(a3.get("confidence", 0.5))
        if a3_conf >= 0.7:
            result["final_verdict"] = "vuln"
            result["final_method"] = f"{result.get('final_method', '')}_a3_blind_spot"
            result["final_confidence"] = a3_conf
            result["vulnerability_type"] = str(a3.get("cwe_type", "CWE-UNKNOWN"))
            result["line_numbers"] = a3.get("line_numbers", [])
            result["remediation"] = str(a3.get("remediation", result.get("remediation", "")))
            result["llm_reasoning"] = (
                f"{result.get('llm_reasoning', '')} [A3 BLIND SPOT: {a3.get('reasoning', '')}]".strip()
            )
            cl = parse_checklist_reasoning(str(a3.get("reasoning", "")))
            if cl:
                result["checklist"] = cl


class MultiTempVotingStrategy:
    """V2 baseline: Agent1 screen → Agent2 multi-temperature weighted voting."""

    def __init__(self, client: Any, params: dict[str, Any]):
        self.client = client
        self.params = params
        self.llm_calls = 0

    def analyze(
        self,
        slice_data: dict[str, Any],
        context: dict[str, Any],
        code_window: str,
        on_stage: StageCallback | None = None,
    ) -> dict[str, Any]:
        context["code_keyline"] = code_window
        context["code"] = slice_data.get("code", "")
        result: dict[str, Any] = {}

        a1 = agent1_screen(self.client, context, self.params)
        self.llm_calls += 1
        result["_agent1_raw"] = a1
        result["_agent1_parsed"] = a1
        if not a1:
            return {**result, "final_verdict": "vuln", "final_method": "llm_parse_failure", "final_confidence": 0.3}
        if a1.get("verdict") != "suspicious":
            return {
                **result,
                "final_verdict": "safe",
                "final_method": "llm_agent1_screened",
                "final_confidence": float(a1.get("confidence", 0.4)),
                "llm_reasoning": str(a1.get("reasoning", "")),
            }

        temps = self.params.get("voting_temperatures", [0.0, 0.3, 0.7])
        weights = self.params.get("voting_weights", {})
        sank = ", ".join(context.get("sanitizers", [])) or "none"
        prompt = VERIFIER_PROMPT_V2.format(
            category=context.get("category", "unknown"),
            reasoning=a1.get("reasoning", ""),
            sink=context.get("sink", "?"),
            sources=context.get("sources", "?"),
            sanitizers=sank,
            dataflow=context.get("dataflow", "?"),
            language=context.get("language", "c"),
            code_keyline=code_window,
        )

        votes: list[tuple[float, str]] = []
        raws: dict[str, Any] = {}
        for temp in temps:
            try:
                resp = self.client.generate(
                    prompt, temperature=temp, max_tokens=self.params.get("agent2_max_tokens", 2048)
                )
                self.llm_calls += 1
                parsed = parse_json(resp, self.params.get("json_parser", "robust"))
                if parsed:
                    verdict = str(parsed.get("verdict", "safe")).lower()
                    votes.append((temp, verdict))
                    raws[str(temp)] = {"verdict": verdict, "reasoning": parsed.get("reasoning", "")}
            except Exception as exc:
                logger.warning("Agent2 vote failed (temp=%s): %s", temp, exc)

        result["_agent2_raws"] = raws
        vuln_score = sum(float(weights.get(str(t), 1.0)) for t, v in votes if v == "vulnerable")
        safe_score = sum(float(weights.get(str(t), 1.0)) for t, v in votes if v != "vulnerable")
        vuln_count = sum(1 for _, v in votes if v == "vulnerable")
        safe_count = len(votes) - vuln_count
        consensus = int(self.params.get("voting_consensus", 2))

        if not votes:
            result.update(final_verdict="vuln", final_method="llm_voting_no_votes", final_confidence=0.4)
        elif vuln_count >= consensus:
            result.update(final_verdict="vuln", final_method="llm_voting_confirmed", final_confidence=0.75)
        elif vuln_score >= 1.5 and vuln_score > safe_score:
            result.update(final_verdict="vuln", final_method="llm_voting_weighted", final_confidence=0.65)
        elif safe_score >= 1.5 or vuln_score < 0.5:
            result.update(final_verdict="safe", final_method="llm_voting_false_positive", final_confidence=0.35)
        else:
            result.update(final_verdict="vuln", final_method="llm_voting_uncertain", final_confidence=0.5)

        result["_voting_summary"] = {
            "vuln": vuln_count, "safe": safe_count, "vuln_score": vuln_score, "safe_score": safe_score
        }
        result["llm_reasoning"] = str(a1.get("reasoning", ""))
        if on_stage:
            on_stage("agent2", result["_voting_summary"])
        return result


class ToolAwareChainStrategy:
    """V4 default: A1 (tool-report router) → A2 (confirm_it or 6-category checklist) → A3 blind-spot."""

    def __init__(self, client: Any, params: dict[str, Any]):
        self.client = client
        self.params = params
        self.llm_calls = 0

    def analyze(
        self,
        slice_data: dict[str, Any],
        context: dict[str, Any],
        code_window: str,
        on_stage: StageCallback | None = None,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        tool_report = slice_data.get("_tool_report")
        if not tool_report:
            from vuln_audit.scanner.tool_aggregator import aggregate

            tool_report = aggregate(slice_data, slice_data.get("language", "c"))

        # --- Deterministic A1-Bypass on no-sink / no-SAST-finding path ---
        # Ablation verified: avoids redundant A1 call on ~77%-90% of functions with zero F1 loss.
        has_static_findings = bool(slice_data.get("sink_type")) or bool(
            tool_report.get("tools_with_findings")
        )
        if self.params.get("a1_bypass_no_sink", True) and not has_static_findings:
            a1 = {
                "initial_verdict": "suspicious",
                "confidence": 0.5,
                "window_suggestion": "full",
                "blind_spot_risk": "high",
                "reasoning": "Deterministic no-sink bypass -> direct full-code 6-category checklist.",
                "_bypassed": True,
            }
            result["_agent1_raw"] = a1
            result["_agent1_parsed"] = a1
            result["_tool_report"] = tool_report
            result["_window_suggestion"] = "full"
            result["agent1_reasoning"] = a1["reasoning"]
            if on_stage:
                on_stage("agent1", a1)
            self._run_a2_full_scan(slice_data, context, result, a1, on_stage)
            return result

        # --- Agent 1: Tool Integrator (reads reports only) ---
        a1 = agent1_integrate(self.client, tool_report, self.params)
        self.llm_calls += 1
        result["_agent1_raw"] = a1
        result["_agent1_parsed"] = a1
        result["_tool_report"] = tool_report
        if on_stage:
            on_stage("agent1", a1 or {"error": "parse_failed"})

        if not a1:
            result.update(
                final_verdict="vuln",
                final_method="tool_aware_a1_failed",
                final_confidence=0.3,
                llm_reasoning="Agent1 failed to parse tool integration strategy.",
            )
            return result

        window_suggestion = str(a1.get("window_suggestion", "full"))
        result["_window_suggestion"] = window_suggestion
        result["agent1_reasoning"] = str(a1.get("reasoning", ""))

        if a1.get("initial_verdict") != "suspicious":
            result.update(
                final_verdict="safe",
                final_method="tool_aware_a1_screened",
                final_confidence=float(a1.get("confidence", 0.5)),
                llm_reasoning=str(a1.get("reasoning", "")),
            )
            if a1.get("blind_spot_risk") in ("high", "medium"):
                if window_suggestion == "full":
                    self._run_a2_full_scan(slice_data, context, result, a1, on_stage)
                else:
                    self._run_a3_with_rag(slice_data, result, a1, code_window, on_stage)
            return result

        # --- No-sink / full-function path: merged A2+A3 6-category checklist ---
        if window_suggestion == "full":
            self._run_a2_full_scan(slice_data, context, result, a1, on_stage)
            return result

        # --- Sink path: A2 focused verifier + optional A3 blind-spot safety net ---
        dynamic_window = self._extract_dynamic_window(slice_data, window_suggestion)
        context["code_keyline"] = dynamic_window
        context["code"] = slice_data.get("code", "")

        agent2_temps = self.params.get("agent2_temperatures")
        if agent2_temps and isinstance(agent2_temps, list) and len(agent2_temps) >= 2:
            a2 = self._run_a2_multi_temp(context, a1, agent2_temps)
        else:
            a2 = agent2_verify(self.client, context, a1, self.params)
            self.llm_calls += 1

        result["_agent2_raw"] = a2
        result["agent2_reasoning"] = str(a2.get("reasoning", ""))
        if on_stage:
            on_stage("agent2", a2)

        # Fix: use Agent2's actual code reasoning (falling back to A1 only if empty)
        a2_reasoning = str(a2.get("reasoning") or a1.get("reasoning", ""))
        result["vulnerability_type"] = str(a2.get("cwe_type", ""))
        result["remediation"] = str(a2.get("remediation", ""))
        result["line_numbers"] = a2.get("line_numbers", [])

        if a2["verdict"] == "false_positive":
            result.update(
                final_verdict="safe",
                final_method="tool_aware_a2_false_positive",
                final_confidence=float(a2.get("confidence", 0.5)),
                llm_reasoning=a2_reasoning,
            )
            if self.params.get("agent3_enabled", True):
                self._run_a3_with_rag(slice_data, result, a1, dynamic_window, on_stage)
            return result

        if a2["verdict"] == "uncertain":
            result.update(
                final_verdict="vuln",
                final_method="tool_aware_a2_uncertain",
                final_confidence=0.5,
                llm_reasoning=a2_reasoning,
            )
            if self.params.get("agent3_enabled", True):
                self._run_a3_with_rag(slice_data, result, a1, dynamic_window, on_stage)
            return result

        result.update(
            final_verdict="vuln",
            final_method="tool_aware_full_pipeline",
            final_confidence=float(a2.get("confidence", 0.8)),
            llm_reasoning=a2_reasoning,
        )
        if a1.get("blind_spot_risk") == "high" and self.params.get("agent3_enabled", True):
            self._run_a3_with_rag(slice_data, result, a1, dynamic_window, on_stage)
        return result

    def _run_a2_full_scan(
        self,
        slice_data: dict[str, Any],
        context: dict[str, Any],
        result: dict[str, Any],
        a1: dict[str, Any],
        on_stage: StageCallback | None,
    ) -> None:
        rag_context = self._query_rag(slice_data, a1)
        rag_section = (
            f"## Known Vulnerability Patterns (RAG)\nRelevant real-world CVEs:\n{rag_context}\n"
            if rag_context
            else ""
        )
        prompt = FULL_SCAN_PROMPT.format(
            rag_section=rag_section,
            language=slice_data.get("language", "c"),
            code=slice_data.get("code", ""),
            sink=context.get("sink", "none"),
            sources=context.get("sources", "unknown"),
            sanitizers=", ".join(context.get("sanitizers", [])) or "none",
            dataflow=context.get("dataflow", "?"),
        )
        try:
            resp = self.client.generate(
                prompt,
                temperature=self.params.get("agent2_temperature", 0.1),
                max_tokens=self.params.get("agent2_max_tokens", 1024),
            )
            parsed = parse_json(resp, self.params.get("json_parser", "robust"))
        except Exception as exc:
            logger.warning("Agent2 full scan failed: %s", exc)
            parsed = None

        self.llm_calls += 1
        result["_agent2_raw"] = parsed or {}
        result["_rag_context"] = rag_context
        if on_stage:
            on_stage("agent2_checklist", parsed or {"error": "parse_failed"})

        if not parsed:
            result.update(
                final_verdict="vuln",
                final_method="tool_aware_full_scan_parse_failed",
                final_confidence=0.3,
                llm_reasoning="Agent2 checklist scan response could not be parsed as JSON.",
            )
            return

        verdict = str(parsed.get("verdict", "")).lower()
        reasoning = str(parsed.get("reasoning", ""))
        result["agent2_reasoning"] = reasoning
        result["llm_reasoning"] = reasoning
        result["vulnerability_type"] = str(parsed.get("cwe_type", ""))
        result["line_numbers"] = parsed.get("line_numbers", [])
        result["remediation"] = str(parsed.get("remediation", ""))
        cl = parse_checklist_reasoning(reasoning)
        if cl:
            result["checklist"] = cl

        if verdict in ("vulnerable", "vuln"):
            result.update(
                final_verdict="vuln",
                final_method="tool_aware_full_scan_vuln",
                final_confidence=float(parsed.get("confidence", 0.7)),
            )
        else:
            result.update(
                final_verdict="safe",
                final_method="tool_aware_full_scan_safe",
                final_confidence=float(parsed.get("confidence", 0.5)),
            )

    def _extract_dynamic_window(self, slice_data: dict[str, Any], suggestion: str) -> str:
        code = str(slice_data.get("code", ""))
        sink_type = slice_data.get("sink_type", "")
        if suggestion == "iris" and sink_type:
            lines = code.split("\n")
            sink_line = int(slice_data.get("line_start", 1))
            window_lines = int(self.params.get("dynamic_iris_lines", 5))
            max_chars = int(self.params.get("iris_max_chars", 3000))
            start = max(0, sink_line - 1 - window_lines)
            end = min(len(lines), sink_line + window_lines)
            window = "\n".join(lines[start:end])
            if len(window) > max_chars:
                window = window[:max_chars] + "\n// ... (truncated)"
            return window
        return code

    def _run_a2_multi_temp(
        self, context: dict[str, Any], a1: dict[str, Any], temperatures: list[float]
    ) -> dict[str, Any]:
        vuln_weight = 0.0
        total_weight = 0.0
        results: list[dict[str, Any]] = []
        threshold = float(self.params.get("voting_threshold", 0.5))

        for temp in temperatures:
            p = copy.deepcopy(self.params)
            p["agent2_temperature"] = temp
            p["agent2_bias"] = "flag_it"
            a2 = agent2_verify(self.client, context, a1, p)
            self.llm_calls += 1
            results.append(a2)
            conf = float(a2.get("confidence", 0.5))
            total_weight += conf
            if a2["verdict"] == "confirmed_vuln":
                vuln_weight += conf

        best = max(results, key=lambda r: float(r.get("confidence", 0)))
        temps_str = ",".join(str(t) for t in temperatures)
        if total_weight > 0 and (vuln_weight / total_weight) >= threshold:
            return {
                "verdict": "confirmed_vuln",
                "confidence": float(best.get("confidence", 0.7)),
                "reasoning": f"multi-temp({temps_str}): {vuln_weight:.2f}/{total_weight:.2f}>={threshold}",
            }
        return {
            "verdict": "false_positive",
            "confidence": float(best.get("confidence", 0.5)),
            "reasoning": f"multi-temp({temps_str}): {vuln_weight:.2f}/{total_weight:.2f}<{threshold}",
        }

    def _run_a3_with_rag(
        self,
        slice_data: dict[str, Any],
        result: dict[str, Any],
        a1: dict[str, Any],
        code_window: str,
        on_stage: StageCallback | None,
    ) -> None:
        rag_context = self._query_rag(slice_data, a1)
        a3 = agent3_blind_spot(
            self.client,
            slice_data,
            result.get("_agent2_raw", {}),
            code_window,
            self.params,
            rag_context=rag_context,
        )
        self.llm_calls += 1
        if on_stage:
            on_stage("agent3", a3 or {"no_findings": True})

        if a3 is None:
            return

        result["_agent3_raw"] = a3
        result["_rag_context"] = rag_context
        result["agent3_reasoning"] = str(a3.get("reasoning", ""))
        cl = parse_checklist_reasoning(str(a3.get("reasoning", "")))
        if cl:
            result["checklist"] = cl

        a3_conf = float(a3.get("confidence", 0.5))
        if a3_conf >= 0.7:
            result["final_verdict"] = "vuln"
            result["final_method"] = f"{result.get('final_method', '')}_a3_blind_spot"
            result["final_confidence"] = a3_conf
            result["vulnerability_type"] = str(a3.get("cwe_type") or result.get("vulnerability_type") or "CWE-UNKNOWN")
            result["line_numbers"] = a3.get("line_numbers", result.get("line_numbers", []))
            if a3.get("remediation"):
                result["remediation"] = str(a3["remediation"])
            result["llm_reasoning"] = (
                f"{result.get('llm_reasoning', '')} [A3 BLIND SPOT: {a3.get('reasoning', '')}]".strip()
            )

    def _query_rag(self, slice_data: dict[str, Any], a1: dict[str, Any]) -> str:
        if not self.params.get("enable_rag", False):
            return ""
        try:
            from vuln_audit.rag import get_vector_store

            vs = get_vector_store()
            if vs is None or vs.count() == 0:
                return ""

            lang = slice_data.get("language", "c")
            sink_cat = slice_data.get("sink_category", "generic")
            blind_spots = a1.get("blind_spot_risk", "")
            fc = a1.get("focus_cwe", "")
            focus_cwes = fc if isinstance(fc, str) else ", ".join(fc) if fc else ""

            query_parts = [f"{lang} {sink_cat} vulnerability"]
            if focus_cwes:
                query_parts.append(focus_cwes)
            if blind_spots:
                query_parts.append(f"blind spot {blind_spots} risk")

            hits = vs.query(" ".join(query_parts), top_k=3, similarity_threshold=0.35)
            if not hits:
                return ""

            lines = []
            for h in hits:
                cwe = h.get("metadata", {}).get("cwe_id", "")
                desc = str(h.get("document", ""))[:300]
                prefix = f"CWE-{cwe}" if cwe and not str(cwe).startswith("CWE-") else str(cwe or "CVE")
                lines.append(f"{prefix}: {desc}")
            return "\n".join(lines)
        except Exception as exc:
            logger.warning("Optional RAG query failed: %s", exc)
            return ""


def create_llm_strategy(client: Any, params: dict[str, Any]):
    mode = params.get("mode", "tool_aware_chain")
    if mode == "single_pass":
        return SinglePassStrategy(client, params)
    if mode == "multi_temp_voting":
        return MultiTempVotingStrategy(client, params)
    if mode == "agent_chain":
        return AgentChainStrategy(client, params)
    return ToolAwareChainStrategy(client, params)
