"""Pipeline presets — V4 Tool-Aware Chain (default), fast single-pass, and V1-V3 baselines."""

from __future__ import annotations

import copy
from typing import Any

PRESET_V1: dict[str, Any] = {
    "static_decision": {
        "no_sink": "uncertain",
        "low_risk_sink": "uncertain",
        "sanitizer_threshold": 0,
        "dataflow_required": True,
    },
    "code_window": {
        "mode": "iris",
        "simple_max_chars": 1500,
        "iris_window_lines": 5,
        "iris_max_chars": 3000,
        "iris_fallback_chars": 2000,
    },
    "llm": {
        "mode": "agent_chain",
        "agent1_enabled": True,
        "agent1_temperature": 0.0,
        "agent1_max_tokens": 2048,
        "agent2_enabled": True,
        "agent2_temperature": 0.1,
        "agent2_max_tokens": 1024,
        "agent2_bias": "flag_it",
        "agent3_enabled": False,
        "agent3_temperature": 0.1,
        "agent3_max_tokens": 512,
    },
    "post_process": {
        "enable_conflict_arbitration": False,
        "enable_confidence_calibration": True,
        "enable_quality_check": True,
    },
    "json_parser": {"mode": "robust"},
}

PRESET_V2: dict[str, Any] = {
    "static_decision": {
        "no_sink": "safe",
        "low_risk_sink": "uncertain",
        "sanitizer_threshold": 0,
        "dataflow_required": True,
    },
    "code_window": {
        "mode": "simple",
        "simple_max_chars": 1500,
    },
    "llm": {
        "mode": "multi_temp_voting",
        "agent1_enabled": True,
        "agent1_temperature": 0.0,
        "agent1_max_tokens": 2048,
        "agent2_enabled": True,
        "agent2_temperature": 0.1,
        "agent2_max_tokens": 2048,
        "agent2_bias": "flag_it",
        "voting_temperatures": [0.0, 0.3, 0.7],
        "voting_weights": {},
        "voting_consensus": 2,
        "agent3_enabled": False,
        "agent3_temperature": 0.1,
        "agent3_max_tokens": 512,
    },
    "post_process": {
        "enable_conflict_arbitration": False,
        "enable_confidence_calibration": True,
        "enable_quality_check": True,
    },
    "json_parser": {"mode": "simple"},
}

PRESET_V3: dict[str, Any] = {
    "static_decision": {
        "no_sink": "safe",
        "low_risk_sink": "safe",
        "sanitizer_threshold": 2,
        "dataflow_required": True,
    },
    "code_window": {
        "mode": "dynamic",
        "simple_max_chars": 3000,
        "dynamic_iris_lines": 5,
        "dynamic_medium_chars": 3000,
    },
    "llm": {
        "mode": "single_pass",
        "single_pass_temperature": 0.3,
        "single_pass_max_tokens": 2048,
    },
    "post_process": {
        "enable_conflict_arbitration": False,
        "enable_confidence_calibration": True,
        "enable_quality_check": True,
    },
    "json_parser": {"mode": "robust"},
}

PRESET_FAST: dict[str, Any] = {
    "static_decision": {
        "no_sink": "uncertain",
        "low_risk_sink": "uncertain",
        "sanitizer_threshold": 0,
        "dataflow_required": False,
    },
    "code_window": {
        "mode": "full",
    },
    "llm": {
        "mode": "single_pass",
        "single_pass_temperature": 0.1,
        "single_pass_max_tokens": 1536,
    },
    "post_process": {
        "enable_conflict_arbitration": False,
        "enable_confidence_calibration": True,
        "enable_quality_check": True,
    },
    "json_parser": {"mode": "robust"},
}

PRESET_V4: dict[str, Any] = {
    "static_decision": {
        "no_sink": "uncertain",
        "low_risk_sink": "uncertain",
        "sanitizer_threshold": 0,
        "dataflow_required": False,
    },
    "code_window": {
        "mode": "dynamic",
        "simple_max_chars": 3000,
        "dynamic_iris_lines": 5,
        "dynamic_medium_chars": 3000,
    },
    "llm": {
        "mode": "tool_aware_chain",
        "agent1_enabled": True,
        "agent1_temperature": 0.0,
        "agent1_max_tokens": 1024,
        "agent2_enabled": True,
        "agent2_temperature": 0.1,
        "agent2_max_tokens": 1536,
        "agent2_bias": "confirm_it",
        "agent3_enabled": True,
        "agent3_temperature": 0.1,
        "agent3_max_tokens": 1536,
        # Disabled by default: ablation proved metadata RAG gives 0 F1 gain
        "enable_rag": False,
    },
    "post_process": {
        "enable_conflict_arbitration": True,
        "arbitrator_max_tokens": 512,
        "enable_confidence_calibration": True,
        "enable_quality_check": True,
    },
    "json_parser": {"mode": "robust"},
}

PRESET_V4_RAG: dict[str, Any] = copy.deepcopy(PRESET_V4)
PRESET_V4_RAG["llm"]["enable_rag"] = True

PRESETS: dict[str, dict[str, Any]] = {
    "v1": PRESET_V1,
    "v2": PRESET_V2,
    "v3": PRESET_V3,
    "fast": PRESET_FAST,
    "v4": PRESET_V4,
    "v4_rag": PRESET_V4_RAG,
}


def get_params(preset: str = "v4", overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return a deep-copied pipeline parameter dictionary for *preset* with optional overrides."""
    if preset not in PRESETS:
        raise ValueError(f"Unknown preset '{preset}'. Available: {', '.join(sorted(PRESETS))}")
    params = copy.deepcopy(PRESETS[preset])

    if overrides:
        for section, value in overrides.items():
            if section in params and isinstance(params[section], dict) and isinstance(value, dict):
                params[section] = {**params[section], **value}
            else:
                params[section] = copy.deepcopy(value)

    return params
