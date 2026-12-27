"""Multi-tool aggregator — normalizes CodeSlicer + optional CodeQL/Semgrep signals."""

from __future__ import annotations

from typing import Any

from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

TOOL_COVERAGE: dict[str, dict[str, Any]] = {
    "codeslicer": {
        "covers": [
            "buffer_overflow", "command_injection", "code_injection",
            "sql_injection", "path_traversal", "format_string",
            "memory_corruption", "integer_overflow", "deserialization",
            "race_condition",
        ],
        "blind_spots": [
            "logic_flaws", "business_logic", "auth_bypass",
            "cryptography_misuse", "configuration",
        ],
    },
    "codeql": {
        "covers": [
            "buffer_overflow", "command_injection", "sql_injection",
            "path_traversal", "format_string", "memory_corruption",
            "integer_overflow", "race_condition", "null_dereference",
            "resource_leak",
        ],
        "blind_spots": ["business_logic", "auth_bypass", "cryptography_misuse"],
    },
    "semgrep": {
        "covers": [
            "command_injection", "code_injection", "sql_injection",
            "path_traversal", "deserialization", "cryptography_misuse",
            "xss",
        ],
        "blind_spots": [
            "memory_corruption", "integer_overflow", "race_condition",
            "use_after_free", "double_free",
        ],
    },
}

UNIVERSAL_BLIND_SPOTS: list[str] = [
    "logic_flaws",
    "business_logic",
    "TOCTOU",
    "cryptography_misuse",
    "integer_overflow",
]


def aggregate(
    slice_data: dict[str, Any],
    language: str,
    codeql_findings: list[dict[str, Any]] | None = None,
    semgrep_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Combine CodeSlicer metadata with optional external SAST findings into a ToolReport."""
    findings: list[dict[str, Any]] = []
    tools_run: list[str] = ["codeslicer"]
    tools_failed: list[str] = []

    cs_patterns = slice_data.get("code_patterns", [])
    sink_type = slice_data.get("sink_type")
    sink_category = slice_data.get("sink_category", "generic")
    risk_level = slice_data.get("risk_level", "low")

    if sink_type:
        findings.append(
            {
                "tool": "codeslicer",
                "type": sink_category,
                "sink": sink_type,
                "risk": risk_level,
                "line": slice_data.get("line_start"),
                "message": f"Sink {sink_type} ({sink_category}), risk={risk_level}",
            }
        )

    for p in cs_patterns:
        findings.append(
            {
                "tool": p.get("source", "codeslicer"),
                "type": p.get("type", p.get("rule", "unknown")),
                "line": p.get("line"),
                "message": p.get("description", p.get("message", "")),
            }
        )

    if codeql_findings is not None:
        tools_run.append("codeql")
        for f in codeql_findings:
            findings.append(
                {
                    "tool": "codeql",
                    "type": f.get("rule", "unknown"),
                    "line": f.get("line"),
                    "severity": f.get("level", "warning"),
                    "message": f.get("message", ""),
                }
            )
    elif language == "c":
        tools_failed.append("codeql (not enabled)")

    if semgrep_findings is not None:
        tools_run.append("semgrep")
        for f in semgrep_findings:
            findings.append(
                {
                    "tool": "semgrep",
                    "type": f.get("check_id", f.get("rule", "unknown")),
                    "line": f.get("line", f.get("start", {}).get("line")),
                    "message": f.get("extra", {}).get("message", f.get("message", "")),
                }
            )
    elif language == "python":
        tools_failed.append("semgrep (not enabled)")

    consensus = _analyze_consensus(findings)
    blind_spots = _identify_blind_spots(findings, tools_run)

    return {
        "tools_run": tools_run,
        "tools_failed": tools_failed,
        "findings": findings,
        "finding_count": len(findings),
        "consensus": consensus,
        "blind_spots": blind_spots,
        "sink": sink_type or "none",
        "sink_category": sink_category,
        "risk_level": risk_level,
        "language": language,
        "has_sanitization": slice_data.get("has_sanitization", False),
        "sanitization_detail": slice_data.get("sanitization_detail", ""),
    }


def _analyze_consensus(findings: list[dict[str, Any]]) -> dict[str, Any]:
    if not findings:
        return {"level": "no_signal", "agreed_area": None, "tool_count": 0, "detail": "all tools silent"}

    tools = {f["tool"] for f in findings}
    types = {f["type"] for f in findings}

    if len(tools) >= 2 and _tools_agree(findings):
        top_type = max(types, key=lambda t: sum(1 for f in findings if f["type"] == t))
        return {
            "level": "high",
            "agreed_area": top_type,
            "tool_count": len(tools),
            "detail": f"{len(tools)} tools agree on sink area",
        }

    if len(tools) == 1 and len(findings) >= 2:
        top_type = max(types, key=lambda t: sum(1 for f in findings if f["type"] == t))
        return {
            "level": "medium",
            "agreed_area": top_type,
            "tool_count": 1,
            "detail": "single tool with multiple findings",
        }

    if len(tools) >= 2 and not _tools_agree(findings):
        return {
            "level": "conflict",
            "agreed_area": None,
            "tool_count": len(tools),
            "detail": f"tools disagree: {', '.join(sorted(types))}",
        }

    top_type = max(types, key=lambda t: sum(1 for f in findings if f["type"] == t)) if types else None
    return {
        "level": "low",
        "agreed_area": top_type,
        "tool_count": len(tools),
        "detail": "single finding or weak signal",
    }


def _tools_agree(findings: list[dict[str, Any]]) -> bool:
    if len(findings) < 2:
        return False
    types = [f["type"] for f in findings]
    return len(set(types)) < len(types)


def _identify_blind_spots(findings: list[dict[str, Any]], tools_run: list[str]) -> list[str]:
    covered: set[str] = set()
    for tool_name in tools_run:
        if tool_name in TOOL_COVERAGE:
            covered.update(TOOL_COVERAGE[tool_name]["covers"])
    for f in findings:
        covered.add(f.get("type", ""))

    blind = [b for b in UNIVERSAL_BLIND_SPOTS if b not in covered]
    for tool_name in tools_run:
        if tool_name in TOOL_COVERAGE:
            for bs in TOOL_COVERAGE[tool_name]["blind_spots"]:
                if bs not in blind and bs not in covered:
                    blind.append(bs)
    return blind
