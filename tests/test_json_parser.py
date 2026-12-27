"""Unit tests for robust LLM JSON parser and 6-category checklist extractor."""

from __future__ import annotations

from vuln_audit.llm.json_parser import parse_checklist_reasoning, parse_json


class TestJsonParser:
    def test_markdown_fenced_json(self) -> None:
        text = '```json\n{"verdict": "vulnerable", "confidence": 0.92}\n```'
        res = parse_json(text)
        assert res == {"verdict": "vulnerable", "confidence": 0.92}

    def test_deepseek_stray_quote_after_float(self) -> None:
        text = '{"verdict":"vulnerable","confidence":1.0","reasoning":"buffer overflow"}'
        res = parse_json(text)
        assert res is not None
        assert res["confidence"] == 1.0
        assert res["verdict"] == "vulnerable"

    def test_truncated_json_recovery(self) -> None:
        text = '{"verdict": "vulnerable", "confidence": 0.85, "reasoning": "unterminated string...'
        res = parse_json(text, mode="robust")
        assert res is not None
        assert res["verdict"] == "vulnerable"
        assert res["confidence"] == 0.85

    def test_non_json_returns_none(self) -> None:
        assert parse_json("no braces at all") is None
        assert parse_json("") is None

    def test_parse_checklist_reasoning(self) -> None:
        text = "UAF=YES INT=NO BOUND=NO RACE=UNCERTAIN ERR=NO LOGIC=NO | dangling pointer at line 12"
        cl = parse_checklist_reasoning(text)
        assert cl is not None
        assert cl["memory"] == "YES"
        assert cl["concurrency"] == "UNCERTAIN"
        assert cl["integer"] == "NO"
        assert cl["logic"] == "NO"
