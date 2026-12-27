"""Pluggable code window strategies (simple, iris, dynamic, full)."""

from __future__ import annotations

from typing import Any


class SimpleCodeWindow:
    """Truncate code to the first N characters."""

    def __init__(self, params: dict[str, Any]):
        self.max_chars = int(params.get("simple_max_chars", 1500))

    def extract(self, slice_data: dict[str, Any]) -> str:
        return str(slice_data.get("code", ""))[: self.max_chars]


class FullCodeWindow:
    """Return the complete function source code without truncation."""

    def __init__(self, params: dict[str, Any]):
        self.params = params

    def extract(self, slice_data: dict[str, Any]) -> str:
        return str(slice_data.get("code", ""))


class IRISCodeWindow:
    """Extract ±N lines around tool-flagged focus lines, falling back to SimpleCodeWindow."""

    def __init__(self, params: dict[str, Any]):
        self.window_lines = int(params.get("iris_window_lines", 5))
        self.max_chars = int(params.get("iris_max_chars", 3000))
        self.fallback = SimpleCodeWindow(
            {"simple_max_chars": params.get("iris_fallback_chars", 2000)}
        )

    def extract(self, slice_data: dict[str, Any]) -> str:
        code = str(slice_data.get("code", ""))
        patterns = slice_data.get("code_patterns", [])
        lines = code.split("\n")

        focus_lines: set[int] = set()
        for p in patterns:
            for ln in p.get("lines", []) or [p.get("line", 0)]:
                if isinstance(ln, int) and ln > 0:
                    focus_lines.add(ln)

        if focus_lines:
            seen: set[int] = set()
            parts: list[str] = []
            for fl in sorted(focus_lines):
                start = max(0, fl - 1 - self.window_lines)
                end = min(len(lines), fl + self.window_lines)
                for i in range(start, end):
                    if i not in seen:
                        seen.add(i)
                        parts.append(lines[i])
                parts.append(f"// --- focus line {fl} ---")
            result = "\n".join(parts)
            if len(result) > self.max_chars:
                result = result[: self.max_chars] + "\n// ... (truncated)"
            return result

        return self.fallback.extract(slice_data)


class DynamicCodeWindow:
    """Signal-driven window: high multi-tool consensus -> IRIS; single signal -> medium; silent -> full."""

    def __init__(self, params: dict[str, Any]):
        self.iris_window = int(params.get("dynamic_iris_lines", 5))
        self.medium_chars = int(params.get("dynamic_medium_chars", 3000))

    def extract(self, slice_data: dict[str, Any]) -> str:
        patterns = slice_data.get("code_patterns", [])
        code = str(slice_data.get("code", ""))
        if not patterns:
            return code

        sources = {
            str(p.get("source", p.get("rule", "")))
            for p in patterns
            if p.get("source", p.get("rule", ""))
        }
        if len(sources) >= 2:
            iris = IRISCodeWindow(
                {
                    "iris_window_lines": self.iris_window,
                    "iris_max_chars": 3000,
                    "iris_fallback_chars": 2000,
                }
            )
            return iris.extract(slice_data)
        if len(sources) == 1:
            return code[: self.medium_chars]
        return code


def create_code_window(params: dict[str, Any]):
    mode = params.get("mode", "simple")
    if mode == "full":
        return FullCodeWindow(params)
    if mode == "iris":
        return IRISCodeWindow(params)
    if mode == "dynamic":
        return DynamicCodeWindow(params)
    return SimpleCodeWindow(params)
