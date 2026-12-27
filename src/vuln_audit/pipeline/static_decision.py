"""Pluggable static decision layer (bypassed by default in V4 Tool-Aware Chain)."""

from __future__ import annotations

from typing import Any


class StaticDecisionStrategy:
    """Rule-based triage: returns 'vuln', 'safe', or 'uncertain'."""

    def __init__(self, params: dict[str, Any]):
        self.no_sink = params.get("no_sink", "safe")
        self.low_risk_sink = params.get("low_risk_sink", "safe")
        self.sanitizer_threshold = int(params.get("sanitizer_threshold", 0))
        self.dataflow_required = bool(params.get("dataflow_required", True))

    def decide(self, slice_data: dict[str, Any]) -> str:
        has_sink = bool(slice_data.get("sink_type"))
        if not has_sink:
            return self.no_sink

        risk = slice_data.get("risk_level", "medium")
        sank = slice_data.get("sanitization_detail", "")
        df = slice_data.get("dataflow_path", "")

        if risk == "high":
            if not sank and (not self.dataflow_required or (df and "?" not in df)):
                return "vuln"

        if self.sanitizer_threshold > 0 and sank:
            sanitizers = [s.strip() for s in sank.split(";") if s.strip()]
            if len(sanitizers) >= self.sanitizer_threshold:
                return "safe"

        if risk == "low" and has_sink:
            return self.low_risk_sink

        return "uncertain"


def create_static_decision(params: dict[str, Any]) -> StaticDecisionStrategy:
    return StaticDecisionStrategy(params)
