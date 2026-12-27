"""Lightweight intra-procedural Source→Sink data-flow tracking on tree-sitter AST."""

from __future__ import annotations

from typing import Any

from vuln_audit.scanner.sink_registry import SINKS, SOURCES, get_risk_level


def _node_text(node: Any, code_bytes: bytes) -> str:
    """Safely extract UTF-8 text from tree-sitter byte offsets."""
    if hasattr(node, "start_byte") and hasattr(node, "end_byte"):
        return code_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
    return ""


class DataFlowAnalyzer:
    """Track data flow from sources to sinks within a single function AST."""

    def __init__(self, language: str):
        self.language = language
        self.sources = SOURCES.get(language, {})
        self.sinks = SINKS.get(language, {})

    def analyze(self, func_node: Any, source_code: str) -> dict[str, Any] | None:
        code_bytes = source_code.encode("utf-8")
        source_vars = self._find_source_vars(func_node, code_bytes)
        if not source_vars:
            return None

        sink_info = self._find_reachable_sink(func_node, source_vars, code_bytes)
        if sink_info is None:
            return None

        var_name, sink_func, sink_category = sink_info
        flow_path = self._build_flow_path(var_name, sink_func, source_vars)

        return {
            "source_var": var_name,
            "source_type": source_vars.get(var_name, "unknown"),
            "sink_function": sink_func,
            "sink_category": sink_category,
            "dataflow_path": flow_path,
            "risk_level": get_risk_level(sink_category),
            "all_sources": list(source_vars.keys()),
        }

    def _find_source_vars(self, func_node: Any, code_bytes: bytes) -> dict[str, str]:
        found: dict[str, str] = {}

        # Function-call sources (e.g. input(), recv())
        call_nodes: list[Any] = []
        self._collect_nodes(func_node, "call_expression", call_nodes)
        self._collect_nodes(func_node, "call", call_nodes)
        for call in call_nodes:
            name = self._call_name(call, code_bytes)
            if name and name in self.sources.get("function_calls", []):
                parent = call.parent if hasattr(call, "parent") else None
                if parent and parent.type in ("assignment", "assignment_expression", "init_declarator"):
                    lhs = self._lhs_of_assignment(parent, code_bytes)
                    if lhs:
                        found[lhs] = f"function:{name}"

        # Object-attribute sources (Python/Java)
        if self.language in ("python", "java"):
            for child in self._walk_tree(func_node):
                node_text = _node_text(child, code_bytes)
                for obj in self.sources.get("objects", []):
                    if obj in node_text:
                        found[self._nearest_var_name(child, code_bytes)] = f"object:{obj}"
                        break

        # Known variable sources (C: argv, environ)
        for child in self._walk_tree(func_node):
            if child.type == "identifier":
                var_text = _node_text(child, code_bytes)
                if var_text in self.sources.get("variables", []):
                    found[var_text] = "parameter_source"

        # Function parameters as external input sources
        for param_node_type in ("parameter_list", "parameters"):
            param_list = self._find_descendant(func_node, param_node_type)
            if param_list:
                for child in self._walk_tree(param_list):
                    if child.type == "identifier":
                        pname = _node_text(child, code_bytes)
                        if pname and pname not in found:
                            found[pname] = "function_parameter"
                break

        self._track_cross_function_flow(func_node, found, code_bytes)
        return found

    def _track_cross_function_flow(
        self, func_node: Any, source_vars: dict[str, str], code_bytes: bytes
    ) -> None:
        assignments: list[Any] = []
        self._collect_nodes(func_node, "assignment", assignments)
        self._collect_nodes(func_node, "assignment_expression", assignments)
        self._collect_nodes(func_node, "init_declarator", assignments)

        for assign in assignments:
            lhs = self._lhs_of_assignment(assign, code_bytes)
            if not lhs:
                continue

            rhs_calls: list[Any] = []
            self._collect_nodes(assign, "call_expression", rhs_calls)
            self._collect_nodes(assign, "call", rhs_calls)

            for call in rhs_calls:
                call_name = self._call_name(call, code_bytes)
                if not call_name:
                    continue
                is_sink = any(
                    call_name == f.rstrip("(") for flist in self.sinks.values() for f in flist
                )
                if is_sink:
                    continue
                for var_name in list(source_vars.keys()):
                    if self._var_in_call_args(call, var_name, code_bytes):
                        if lhs not in source_vars:
                            source_vars[lhs] = f"cross_function:{var_name}→{call_name}"
                        break

    def _find_reachable_sink(
        self, func_node: Any, source_vars: dict[str, str], code_bytes: bytes
    ) -> tuple[str, str, str] | None:
        call_nodes: list[Any] = []
        self._collect_nodes(func_node, "call_expression", call_nodes)
        self._collect_nodes(func_node, "call", call_nodes)

        for call in call_nodes:
            name = self._call_name(call, code_bytes)
            if not name:
                continue

            for category, functions in self.sinks.items():
                for fname in functions:
                    bare_fname = fname.rstrip("(")
                    matched = (
                        name == bare_fname
                        or name == fname
                        or (bare_fname.startswith(".") and name.endswith(bare_fname))
                    )
                    if matched:
                        for var in source_vars:
                            if self._var_in_call_args(call, var, code_bytes):
                                return (var, name, category)
                        if source_vars:
                            first_var = next(iter(source_vars.keys()))
                            return (first_var, name, category)

        return None

    def _var_in_call_args(self, call_node: Any, var_name: str, code_bytes: bytes) -> bool:
        for child in call_node.children:
            if child.type in ("argument_list", "arguments"):
                return self._has_identifier(child, var_name, code_bytes)
        return False

    def _has_identifier(self, node: Any, var_name: str, code_bytes: bytes) -> bool:
        if hasattr(node, "type") and node.type == "identifier":
            return _node_text(node, code_bytes) == var_name
        if hasattr(node, "children"):
            for child in node.children:
                if self._has_identifier(child, var_name, code_bytes):
                    return True
        return False

    @staticmethod
    def _build_flow_path(var_name: str, sink_func: str, source_vars: dict[str, str]) -> str:
        source_type = source_vars.get(var_name, "unknown")
        return f"{var_name} ({source_type}) → {sink_func}"

    def _collect_nodes(self, node: Any, node_type: str, results: list[Any]) -> None:
        if hasattr(node, "type") and node.type == node_type:
            results.append(node)
        if hasattr(node, "children"):
            for child in node.children:
                self._collect_nodes(child, node_type, results)

    def _walk_tree(self, node: Any):
        yield node
        if hasattr(node, "children"):
            for child in node.children:
                yield from self._walk_tree(child)

    def _call_name(self, call_node: Any, code_bytes: bytes) -> str | None:
        func_child = call_node.child_by_field_name("function") if hasattr(call_node, "child_by_field_name") else None
        if func_child is not None:
            return _node_text(func_child, code_bytes).strip()
        for child in call_node.children:
            if child.type in ("identifier", "attribute", "field_expression"):
                return _node_text(child, code_bytes).strip()
        func_text = _node_text(call_node, code_bytes)
        paren = func_text.find("(")
        return func_text[:paren].strip() if paren > 0 else None

    def _lhs_of_assignment(self, assign_node: Any, code_bytes: bytes) -> str | None:
        for child in assign_node.children:
            if child.type == "identifier":
                return _node_text(child, code_bytes)
            if child.type in ("assignment", "subscript", "attribute", "pointer_declarator"):
                for sub in child.children:
                    if sub.type == "identifier":
                        return _node_text(sub, code_bytes)
        return None

    def _find_descendant(self, node: Any, target_type: str) -> Any | None:
        for child in getattr(node, "children", []):
            if child.type == target_type:
                return child
            if child.type in ("function_declarator", "pointer_declarator", "init_declarator"):
                found = self._find_descendant(child, target_type)
                if found is not None:
                    return found
        return None

    def _nearest_var_name(self, node: Any, code_bytes: bytes) -> str:
        current = node
        while hasattr(current, "parent") and current.parent is not None:
            current = current.parent
            if current.type in ("assignment", "variable_declaration", "init_declarator"):
                for child in current.children:
                    if child.type == "identifier":
                        return _node_text(child, code_bytes)
        return "unknown_var"
