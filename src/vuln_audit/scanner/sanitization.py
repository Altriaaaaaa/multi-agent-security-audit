"""Sanitization and input-validation pattern detector."""

from __future__ import annotations

import re
from typing import Any

from vuln_audit.scanner.sink_registry import SANITIZATION_PATTERNS


class SanitizationDetector:
    """Check whether a code slice contains sanitization / validation patterns."""

    def __init__(self, language: str):
        self.language = language
        self.patterns: list[tuple[str, str]] = SANITIZATION_PATTERNS.get(language, [])

    def detect(self, code: str) -> dict[str, Any]:
        details: list[str] = []
        for pattern, label in self.patterns:
            try:
                if re.search(pattern, code):
                    details.append(label)
            except re.error:
                continue

        has = len(details) > 0
        confidence = min(0.9, len(details) * 0.3) if has else 0.0
        return {
            "has_sanitization": has,
            "details": details,
            "confidence": round(confidence, 2),
        }

    def detect_in_function(self, func_node: Any, source_code: str) -> dict[str, Any]:
        """Run detection on the UTF-8 byte span of *func_node*."""
        if hasattr(func_node, "start_byte") and hasattr(func_node, "end_byte"):
            code_bytes = source_code.encode("utf-8")
            code = code_bytes[func_node.start_byte : func_node.end_byte].decode(
                "utf-8", errors="replace"
            )
        else:
            code = source_code
        return self.detect(code)

    def is_likely_safe(self, code: str, sink_category: str) -> bool:
        if not code:
            return False
        result = self.detect(code)
        if not result["has_sanitization"]:
            return False
        details = result["details"]
        strong_signals = {
            "sql_injection": ["parameterized_query", "prepared_statement"],
            "xss": ["html_escape", "output_encoding"],
            "code_injection": ["safe_parse", "safe_eval_ast_whitelist"],
            "command_injection": ["subprocess_list_args", "shell_escape"],
            "buffer_overflow": ["length_check", "safe_snprintf", "safe_strncpy"],
            "path_traversal": ["path_normalize", "path_safe"],
            "deserialization": ["safe_parse"],
            "ssrf": ["input_validation"],
        }
        return any(s in details for s in strong_signals.get(sink_category, []))
