"""AST-based code slicer with data-flow, sanitization awareness, and multi-language support.

Fixes vs v0.1 baseline:
- Supports Python `call` / `attribute` AST nodes in addition to C `call_expression` / `field_expression`.
- Slices source text via UTF-8 byte offsets so Unicode/Chinese comments never corrupt slices.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import tree_sitter_c as ts_c
import tree_sitter_python as ts_py
from tree_sitter import Language, Parser

from vuln_audit.scanner.dataflow import DataFlowAnalyzer
from vuln_audit.scanner.sanitization import SanitizationDetector
from vuln_audit.scanner.sink_registry import SINKS, get_risk_level
from vuln_audit.utils.file_utils import detect_language
from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

try:
    import tree_sitter_java as ts_java

    _HAS_JAVA = True
except ImportError:
    _HAS_JAVA = False


_C_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {"if", "else", "for", "while", "switch", "case", "CASE", "return", "do", "goto"}
)


class CodeSlicer:
    """Extract function-level code slices with AST sink, data-flow, and sanitization context."""

    def __init__(self) -> None:
        self.c_lang = Language(ts_c.language())
        self.py_lang = Language(ts_py.language())
        self.parsers: dict[str, Parser] = {
            "c": Parser(self.c_lang),
            "python": Parser(self.py_lang),
        }
        if _HAS_JAVA:
            self.java_lang = Language(ts_java.language())
            self.parsers["java"] = Parser(self.java_lang)

        self.sink_functions: dict[str, dict[str, list[str]]] = SINKS

    def slice_code(
        self,
        code: str,
        language: str,
        *,
        enable_dataflow: bool = True,
        enable_sanitization: bool = True,
    ) -> list[dict[str, Any]]:
        """Slice *code* into function-level dicts with static analysis metadata."""
        if language not in self.parsers:
            logger.warning("Unsupported language: %s", language)
            return []

        code_bytes = code.encode("utf-8")
        tree = self.parsers[language].parse(code_bytes)
        root = tree.root_node

        df_analyzer = DataFlowAnalyzer(language) if enable_dataflow else None
        san_detector = SanitizationDetector(language) if enable_sanitization else None

        slices: list[dict[str, Any]] = []
        func_node_type = "method_declaration" if language == "java" else "function_definition"
        raw_func_nodes = self._find_nodes(root, func_node_type)

        # Filter out bogus C function_definition nodes caused by missing return types / macros
        # (e.g. tree-sitter-c mis-parsing `else if (...) { ... }` as a function named `if`).
        func_nodes: list[Any] = []
        for fn in raw_func_nodes:
            if language == "c":
                fname = self._extract_function_name(fn, language)
                if fname in _C_CONTROL_KEYWORDS:
                    continue
            func_nodes.append(fn)

        # Coverage guard: if parsed function nodes cover <50% of a substantial snippet
        # (e.g. GNU-style function missing return type or C++ class method parsed as ERROR),
        # fall back to the full root translation unit so we never silently drop 95%+ of code.
        total_covered = sum(fn.end_byte - fn.start_byte for fn in func_nodes)
        if not func_nodes or (len(code_bytes) > 120 and total_covered < len(code_bytes) * 0.5):
            func_nodes = [root]
        else:
            # Also inspect top-level ERROR nodes (truncated / incomplete C snippets)
            error_nodes = self._find_nodes(root, "ERROR")
            for err_node in error_nodes:
                inside_func = any(
                    fn.start_byte <= err_node.start_byte and err_node.end_byte <= fn.end_byte
                    for fn in func_nodes
                )
                if not inside_func and err_node.end_byte - err_node.start_byte > 10:
                    func_nodes.append(err_node)

        for func_node in func_nodes:
            func_code = code_bytes[func_node.start_byte : func_node.end_byte].decode(
                "utf-8", errors="replace"
            )
            func_name = self._extract_function_name(func_node, language)
            sink_info = self._find_sink_in_function(func_node, language)

            line_start = (
                func_node.start_point[0] + 1
                if func_node.type not in ("translation_unit", "module", "program")
                else 1
            )
            line_end = (
                func_node.end_point[0] + 1
                if func_node.type not in ("translation_unit", "module", "program")
                else code.count("\n") + 1
            )

            if not sink_info:
                slices.append(
                    {
                        "function_name": func_name,
                        "code": func_code,
                        "language": language,
                        "line_start": line_start,
                        "line_end": line_end,
                        "sink_type": None,
                        "sink_category": "generic",
                        "risk_level": "medium",
                        "has_sanitization": False,
                        "sanitization_detail": "",
                        "sanitization_confidence": 0.0,
                        "source_var": "",
                        "source_type": "unknown",
                        "dataflow_path": "",
                        "ast_confidence": 0.0,
                        "code_patterns": [],
                    }
                )
                continue

            df_result = df_analyzer.analyze(func_node, code) if df_analyzer else None
            san_result = (
                san_detector.detect_in_function(func_node, code)
                if san_detector
                else {"has_sanitization": False, "details": [], "confidence": 0.0}
            )
            risk_level = self._assess_risk(sink_info["category"], df_result, san_result)

            slice_data: dict[str, Any] = {
                "function_name": func_name,
                "code": func_code,
                "language": language,
                "line_start": line_start,
                "line_end": line_end,
                "sink_type": sink_info["function"],
                "sink_category": sink_info["category"],
                "risk_level": risk_level,
                "has_sanitization": san_result["has_sanitization"],
                "sanitization_detail": "; ".join(san_result["details"])
                if san_result["details"]
                else "",
                "sanitization_confidence": san_result["confidence"],
                "code_patterns": [],
            }

            if df_result:
                slice_data.update(
                    {
                        "source_var": df_result["source_var"],
                        "source_type": df_result["source_type"],
                        "dataflow_path": df_result["dataflow_path"],
                        "ast_confidence": self._calc_ast_confidence(df_result, san_result),
                    }
                )
            else:
                slice_data.update(
                    {
                        "source_var": "",
                        "source_type": "unknown",
                        "dataflow_path": f"? → {sink_info['function']}",
                        "ast_confidence": 0.3,
                    }
                )

            slices.append(slice_data)

        return slices

    def slice_file(self, file_path: str | Path, **kwargs: Any) -> list[dict[str, Any]]:
        """Slice a source file from disk."""
        path = Path(file_path)
        language = detect_language(path)
        if not language:
            return []
        code = path.read_text(encoding="utf-8-sig", errors="ignore")
        slices = self.slice_code(code, language, **kwargs)
        for slc in slices:
            slc["file"] = str(path)
        return slices

    # ------------------------------------------------------------------
    # AST call extraction & sink matching
    # ------------------------------------------------------------------

    def _find_sink_in_function(self, func_node: Any, language: str) -> dict[str, str] | None:
        """Return highest-risk sink actually invoked in *func_node*."""
        called_functions: set[str] = set()
        self._collect_calls(func_node, language, called_functions)

        risk_order = {"high": 0, "medium": 1, "low": 2}
        candidates: list[tuple[int, int, str, str]] = []
        for category, functions in self.sink_functions.get(language, {}).items():
            for raw_sink in functions:
                norm_sink = raw_sink.rstrip("(")
                if self._sink_matches_calls(norm_sink, called_functions):
                    risk = get_risk_level(category)
                    prio = risk_order.get(risk, 1)
                    candidates.append((prio, -len(norm_sink), norm_sink, category))

        candidates.sort()
        if candidates:
            _, _, sink_name, category = candidates[0]
            return {"function": sink_name, "category": category}
        return None

    @staticmethod
    def _sink_matches_calls(norm_sink: str, called: set[str]) -> bool:
        """Match a normalized sink pattern against AST-collected call names."""
        if norm_sink in called:
            return True
        # Method suffix like ".raw" matches "Model.objects.raw"
        if norm_sink.startswith("."):
            return any(c.endswith(norm_sink) for c in called)
        # Dotted sink like "cursor.execute" matches "self.cursor.execute"
        if "." in norm_sink:
            suffix = "." + norm_sink
            return any(c.endswith(suffix) for c in called)
        return False

    @staticmethod
    def _collect_calls(node: Any, language: str, called: set[str]) -> None:
        """Recursively collect invoked function/method names from AST call nodes."""
        if language == "c" and node.type == "call_expression":
            func_node = node.child_by_field_name("function")
            if func_node is not None:
                name = CodeSlicer._resolve_c_call_name(func_node)
                if name:
                    called.add(name)
        elif language == "python" and node.type == "call":
            func_node = node.child_by_field_name("function")
            if func_node is not None:
                names = CodeSlicer._resolve_python_call_names(func_node)
                called.update(names)
        elif language == "java" and node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            obj_node = node.child_by_field_name("object")
            if name_node is not None:
                mname = name_node.text.decode("utf-8", errors="replace")
                called.add(mname)
                if obj_node is not None:
                    oname = obj_node.text.decode("utf-8", errors="replace")
                    called.add(f"{oname}.{mname}")

        for child in node.children:
            CodeSlicer._collect_calls(child, language, called)

    @staticmethod
    def _resolve_c_call_name(func_node: Any) -> str | None:
        if func_node.type == "identifier":
            return func_node.text.decode("utf-8", errors="replace")
        if func_node.type == "field_expression":
            field = func_node.child_by_field_name("field")
            if field is not None:
                return field.text.decode("utf-8", errors="replace")
        return None

    @staticmethod
    def _resolve_python_call_names(func_node: Any) -> list[str]:
        """Resolve Python call target: `eval`, `os.system`, `pickle.loads`, `self.cursor.execute`."""
        if func_node.type == "identifier":
            return [func_node.text.decode("utf-8", errors="replace")]
        if func_node.type == "attribute":
            full = func_node.text.decode("utf-8", errors="replace")
            names = [full]
            attr = func_node.child_by_field_name("attribute")
            if attr is not None:
                attr_name = attr.text.decode("utf-8", errors="replace")
                # Keep dotted suffix (e.g. ".raw", ".execute") without polluting bare names like "exec"
                names.append(f".{attr_name}")
            return names
        return []

    # ------------------------------------------------------------------
    # Risk assessment & AST helpers
    # ------------------------------------------------------------------

    def _assess_risk(
        self,
        sink_category: str,
        df_result: dict[str, Any] | None,
        san_result: dict[str, Any],
    ) -> str:
        base_risk = get_risk_level(sink_category)

        strong_signals = {
            "command_injection": ["shell_escape", "subprocess_list_args", "command_allowlist"],
            "sql_injection": ["parameterized_query", "prepared_statement"],
            "code_injection": ["exec_sandbox", "safe_parse", "safe_eval_ast_whitelist"],
            "buffer_overflow": [
                "length_check", "sizeof_bound", "sizeof_bound_reverse",
                "numeric_bound", "size_guard",
                "safe_strncpy", "safe_strncat", "safe_snprintf",
                "scanf_bounded", "memcpy_sizeof", "strncat_bounded",
                "snprintf_bounded",
            ],
            "path_traversal": ["path_normalize"],
            "deserialization": ["safe_parse"],
            "format_string": ["printf_format_literal"],
            "credential_hardcoding": ["env_var_credential"],
            "memory_corruption": [
                "null_check", "null_check_ptr", "ptr_null_guard_early_return", "safe_free"
            ],
            "ssrf": ["input_validation"],
            "xss": ["html_escape", "output_encoding"],
            "integer_overflow": [
                "size_guard", "numeric_bound", "length_check", "ptr_null_guard_early_return"
            ],
        }
        relevant_patterns = {
            "command_injection": strong_signals["command_injection"] + ["allowlist_check", "strip", "regex_sanitize"],
            "sql_injection": strong_signals["sql_injection"],
            "code_injection": strong_signals["code_injection"] + ["allowlist_check"],
            "buffer_overflow": strong_signals["buffer_overflow"] + ["null_check", "safe_fgets"],
            "path_traversal": strong_signals["path_traversal"],
            "deserialization": strong_signals["deserialization"],
            "format_string": strong_signals["format_string"],
            "credential_hardcoding": strong_signals["credential_hardcoding"],
            "memory_corruption": strong_signals["memory_corruption"] + ["strchr_null_check", "token_null_guard"],
            "ssrf": strong_signals["ssrf"],
            "xss": strong_signals["xss"],
            "integer_overflow": strong_signals["integer_overflow"] + ["null_check"],
        }

        if san_result.get("has_sanitization"):
            details = san_result.get("details", [])
            relevant = relevant_patterns.get(sink_category, [])
            relevant_details = [d for d in details if d in relevant]
            relevant_conf = min(0.9, len(relevant_details) * 0.3) if relevant_details else 0.0
            has_strong = any(s in details for s in strong_signals.get(sink_category, []))

            if has_strong or relevant_conf >= 0.6:
                return "low"
            if relevant_conf >= 0.3:
                base_risk = {"high": "medium", "medium": "low", "low": "low"}.get(base_risk, base_risk)

        self_contained = {
            "memory_corruption", "integer_overflow", "credential_hardcoding", "format_string"
        }
        if df_result is None and sink_category not in self_contained:
            base_risk = {"high": "medium", "medium": "low", "low": "low"}.get(base_risk, base_risk)

        return base_risk

    @staticmethod
    def _calc_ast_confidence(df_result: dict[str, Any], san_result: dict[str, Any]) -> float:
        score = 0.5
        if df_result.get("dataflow_path") and "→" in df_result["dataflow_path"]:
            score += 0.2
        if df_result.get("source_var") and df_result["source_var"] != "unknown_var":
            score += 0.15
        if san_result.get("has_sanitization"):
            score -= 0.2
        return round(max(0.0, min(1.0, score)), 2)

    def _find_nodes(self, node: Any, node_type: str, results: list[Any] | None = None) -> list[Any]:
        if results is None:
            results = []
        if hasattr(node, "type") and node.type == node_type:
            results.append(node)
        for child in getattr(node, "children", []):
            self._find_nodes(child, node_type, results)
        return results

    @staticmethod
    def _extract_function_name(func_node: Any, language: str) -> str:
        if func_node.type in ("translation_unit", "module", "program"):
            return "<module>"
        if func_node.type == "ERROR":
            return "<parse_error>"
        if language == "c":
            for child in func_node.children:
                if child.type == "function_declarator":
                    for sub in child.children:
                        if sub.type == "identifier":
                            return sub.text.decode("utf-8", errors="replace")
                elif child.type in ("pointer_declarator", "init_declarator"):
                    for sub in child.children:
                        if sub.type == "function_declarator":
                            for ssub in sub.children:
                                if ssub.type == "identifier":
                                    return ssub.text.decode("utf-8", errors="replace")
        elif language in ("python", "java"):
            for child in func_node.children:
                if child.type == "identifier":
                    return child.text.decode("utf-8", errors="replace")
        return "unknown"
