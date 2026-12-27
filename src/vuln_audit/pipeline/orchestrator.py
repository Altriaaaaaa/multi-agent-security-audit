"""Pipeline orchestrator — assembles and executes the modular multi-agent pipeline."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from vuln_audit.pipeline.code_window import create_code_window
from vuln_audit.pipeline.post_processor import create_post_processor
from vuln_audit.pipeline.presets import get_params
from vuln_audit.pipeline.static_decision import create_static_decision
from vuln_audit.pipeline.strategies import StageCallback, build_context, create_llm_strategy
from vuln_audit.scanner.tool_aggregator import aggregate
from vuln_audit.utils.cache import CacheManager

_PIPELINE_VERSION = "3.0"


def _make_cache_key(slice_data: dict[str, Any], params: dict[str, Any], model_name: str = "") -> str:
    """Deterministic SHA-256 cache key over FULL code + language + sink + model + params."""
    payload = {
        "pipeline_version": _PIPELINE_VERSION,
        "model": model_name,
        "code": slice_data.get("code", ""),
        "sink": slice_data.get("sink_type") or "",
        "language": slice_data.get("language", "c"),
        "patterns": slice_data.get("code_patterns", []),
        "params": params,
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _usage_delta(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    return {
        "calls": max(0, int(after.get("calls", 0)) - int(before.get("calls", 0))),
        "prompt_tokens": max(0, int(after.get("prompt_tokens", 0)) - int(before.get("prompt_tokens", 0))),
        "completion_tokens": max(
            0, int(after.get("completion_tokens", 0)) - int(before.get("completion_tokens", 0))
        ),
        "total_tokens": max(0, int(after.get("total_tokens", 0)) - int(before.get("total_tokens", 0))),
        "latency_ms": round(
            max(0.0, float(after.get("latency_ms", 0.0)) - float(before.get("latency_ms", 0.0))), 2
        ),
    }


def run_pipeline(
    slice_data: dict[str, Any],
    client: Any,
    params: dict[str, Any],
    *,
    cache: CacheManager | None = None,
    use_cache: bool = True,
    codeql_findings: list[dict[str, Any]] | None = None,
    semgrep_findings: list[dict[str, Any]] | None = None,
    on_stage: StageCallback | None = None,
) -> dict[str, Any]:
    """Execute the full modular pipeline on a single function slice."""
    model_name = getattr(client, "model", "")
    active_cache = cache if use_cache else None
    cache_key = _make_cache_key(slice_data, params, model_name) if active_cache else ""

    if active_cache is not None:
        cached = active_cache.get(cache_key)
        if isinstance(cached, dict):
            cached["_cache_hit"] = True
            if on_stage:
                on_stage("cache_hit", {"final_verdict": cached.get("final_verdict")})
            return cached

    usage_before = (
        client.get_usage_snapshot() if hasattr(client, "get_usage_snapshot") else {}
    )
    working_slice = dict(slice_data)
    result = dict(slice_data)
    result["_cache_hit"] = False

    # --- Layer 0: Static decision (bypassed in V4 tool_aware_chain) ---
    llm_params = dict(params.get("llm", {}))
    llm_mode = llm_params.get("mode", "tool_aware_chain")
    if llm_mode != "tool_aware_chain":
        static_strategy = create_static_decision(params.get("static_decision", {}))
        decision = static_strategy.decide(working_slice)
        result["_static_decision"] = decision
        if on_stage:
            on_stage("static_decision", {"decision": decision})
        if decision in ("vuln", "safe"):
            result["final_verdict"] = decision
            result["final_method"] = "static_deterministic"
            result["final_confidence"] = 0.9
            result["llm_reasoning"] = f"Static deterministic decision ({decision})."
            result["_llm_calls"] = 0
            result["_usage"] = _usage_delta(usage_before, usage_before)
            return result
    else:
        result["_static_decision"] = "bypassed_v4"

    # --- Layer 1: Code window & structured context ---
    window_strategy = create_code_window(params.get("code_window", {}))
    code_window = window_strategy.extract(working_slice)
    result["_code_window"] = code_window[:500] + ("..." if len(code_window) > 500 else "")
    context = build_context(working_slice)
    result["_context"] = context

    # --- Layer 1.5: Multi-tool aggregation (V4) ---
    if llm_mode == "tool_aware_chain":
        tool_report = aggregate(
            working_slice,
            working_slice.get("language", "c"),
            codeql_findings=codeql_findings,
            semgrep_findings=semgrep_findings,
        )
        tool_report["_code_len"] = len(working_slice.get("code", ""))
        tool_report["_func_name"] = working_slice.get("function_name", "?")
        tool_report["_sources"] = working_slice.get("source_var") or "unknown"
        tool_report["_dataflow"] = working_slice.get("dataflow_path") or "?"
        working_slice["_tool_report"] = tool_report
        result["_tool_report_summary"] = {
            "tools_run": tool_report["tools_run"],
            "tools_failed": tool_report["tools_failed"],
            "consensus": tool_report["consensus"]["level"],
            "blind_spots": tool_report["blind_spots"],
            "finding_count": tool_report["finding_count"],
        }
        if on_stage:
            on_stage("tool_aggregator", result["_tool_report_summary"])

    # --- Layer 2-4: Multi-agent LLM strategy ---
    llm_params["json_parser"] = params.get("json_parser", {}).get("mode", "robust")
    llm_strategy = create_llm_strategy(client, llm_params)
    llm_result = llm_strategy.analyze(working_slice, context, code_window, on_stage=on_stage)
    result.update(llm_result)
    result["_llm_calls"] = llm_strategy.llm_calls

    # --- Layer 5: Post-processing (Arbitration + Calibration + Quality Check) ---
    post_params = params.get("post_process", {})
    post_processor = create_post_processor(client, post_params)
    result = post_processor.process(result, working_slice, post_params)
    if on_stage:
        on_stage(
            "post_process",
            {
                "final_verdict": result.get("final_verdict"),
                "final_confidence": result.get("final_confidence"),
                "final_method": result.get("final_method"),
                "calibration_note": result.get("_calibration_note", ""),
                "quality_warnings": result.get("_quality_warnings", []),
            },
        )

    usage_after = client.get_usage_snapshot() if hasattr(client, "get_usage_snapshot") else {}
    delta = _usage_delta(usage_before, usage_after)
    if delta["calls"] == 0 and result.get("_llm_calls", 0) > 0:
        delta["calls"] = int(result["_llm_calls"])
    result["_usage"] = delta

    # --- Cache write (skip parse failures so transient errors aren't pinned) ---
    final_method = str(result.get("final_method", ""))
    is_cacheable = (
        (final_method.startswith("tool_aware") or final_method.startswith("llm"))
        and "failed" not in final_method
        and "failure" not in final_method
    )
    if active_cache is not None and is_cacheable:
        active_cache.set(cache_key, result)

    return result


__all__ = ["get_params", "run_pipeline"]
