"""Robust JSON parsing and checklist extraction for LLM outputs."""

from __future__ import annotations

import json
import re
from typing import Any

from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

_CHECKLIST_KEY_MAP = {
    "UAF": "memory",
    "MEMORY": "memory",
    "INT": "integer",
    "INTEGER": "integer",
    "BOUND": "boundary",
    "BOUNDARY": "boundary",
    "RACE": "concurrency",
    "CONCURRENCY": "concurrency",
    "ERR": "error_paths",
    "ERROR": "error_paths",
    "LOGIC": "logic",
}


def parse_json(text: str, mode: str = "robust") -> dict[str, Any] | None:
    """Parse a JSON object from LLM text with truncation and quirk recovery."""
    if not text or not isinstance(text, str):
        return None

    cleaned = text.strip()
    # Extract markdown fenced block if present
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned)
    if fence:
        cleaned = fence.group(1).strip()
    else:
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```\s*$", "", cleaned)

    # Fix model quirk: stray quote right after a decimal number: {"confidence":1.0","...}
    cleaned = re.sub(r'(\d+\.\d+)(",)', r"\1,", cleaned).strip()

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{[\s\S]*", cleaned)
    if not match:
        logger.warning("JSON parse failed (no opening brace): %s", text[:100])
        return None

    json_str = match.group()
    try:
        parsed = json.loads(json_str)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    if mode == "simple":
        open_b = json_str.count("{") - json_str.count("}")
        if open_b > 0:
            try:
                parsed = json.loads(json_str + "}" * open_b)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        return None

    # Robust mode: walk JSON string boundaries and recover last complete top-level field
    depth = 0
    in_string = False
    last_complete = 1
    i = 1
    while i < len(json_str):
        ch = json_str[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in "{[":
                depth += 1
            elif ch in "}]":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                last_complete = i
        i += 1

    truncated = json_str[:last_complete].rstrip(",").rstrip()
    if truncated.count('"') % 2 != 0:
        truncated += '"'
    missing_braces = truncated.count("{") - truncated.count("}")
    if missing_braces > 0:
        truncated += "}" * missing_braces

    try:
        parsed = json.loads(truncated)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    logger.warning("JSON parse failed after recovery: %s", text[:120])
    return None


def parse_checklist_reasoning(reasoning: str) -> dict[str, str] | None:
    """Extract structured 6-category checklist answers from reasoning text if present."""
    if not reasoning:
        return None
    matches = re.findall(
        r"\b(UAF|MEMORY|INT|INTEGER|BOUND|BOUNDARY|RACE|CONCURRENCY|ERR|ERROR|LOGIC)\s*=\s*([A-Za-z]+)",
        reasoning,
        flags=re.IGNORECASE,
    )
    if not matches:
        return None

    result = {
        "memory": "N/A",
        "integer": "N/A",
        "boundary": "N/A",
        "concurrency": "N/A",
        "error_paths": "N/A",
        "logic": "N/A",
    }
    for key, val in matches:
        canon = _CHECKLIST_KEY_MAP.get(key.upper())
        if canon:
            result[canon] = val.upper()
    return result
