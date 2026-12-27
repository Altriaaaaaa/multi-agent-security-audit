"""Unit tests for AST-based CodeSlicer (C, Python, UTF-8 byte offsets, no false positives)."""

from __future__ import annotations

from vuln_audit.scanner.code_slicer import CodeSlicer


class TestCodeSlicer:
    def setup_method(self) -> None:
        self.slicer = CodeSlicer()

    def test_c_buffer_overflow_detected(self) -> None:
        code = """
#include <string.h>
void vuln(char *input) {
    char buf[64];
    strcpy(buf, input);
}
"""
        slices = self.slicer.slice_code(code, "c")
        assert len(slices) == 1
        slc = slices[0]
        assert slc["function_name"] == "vuln"
        assert slc["sink_type"] == "strcpy"
        assert slc["sink_category"] == "buffer_overflow"
        assert slc["source_var"] == "input"

    def test_c_variable_named_system_not_flagged_as_sink(self) -> None:
        code = """
typedef struct { int id; } SystemInfo;
int inspect_info(SystemInfo *system) {
    return system ? system->id : -1;
}
"""
        slices = self.slicer.slice_code(code, "c")
        assert len(slices) == 1
        assert slices[0]["sink_type"] is None
        assert slices[0]["sink_category"] == "generic"

    def test_c_safe_with_length_check(self) -> None:
        code = """
#include <string.h>
void safe(char *input) {
    char buf[64];
    if (strlen(input) < sizeof(buf)) {
        strcpy(buf, input);
    }
}
"""
        slices = self.slicer.slice_code(code, "c")
        assert len(slices) == 1
        assert slices[0]["has_sanitization"] is True
        assert slices[0]["risk_level"] in ("low", "medium")

    def test_c_unicode_chinese_comments_slice_intact(self) -> None:
        code = """
// 这是中文注释，用于验证 UTF-8 多字节偏移切片不会截断函数体
#include <string.h>
void unicode_func(char *用户输入) {
    char buf[32];
    /* 另一段中文注释 */
    strcpy(buf, 用户输入);
}
"""
        slices = self.slicer.slice_code(code, "c")
        assert len(slices) == 1
        assert slices[0]["code"].startswith("void unicode_func")
        assert slices[0]["code"].rstrip().endswith("}")
        assert slices[0]["sink_type"] == "strcpy"

    def test_python_eval_detected(self) -> None:
        code = """
def vuln(user_input):
    return eval(user_input)
"""
        slices = self.slicer.slice_code(code, "python")
        assert len(slices) == 1
        assert slices[0]["sink_type"] == "eval"
        assert slices[0]["sink_category"] == "code_injection"

    def test_python_sql_injection_detected(self) -> None:
        code = '''
def vuln(cursor, user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
'''
        slices = self.slicer.slice_code(code, "python")
        assert len(slices) == 1
        assert slices[0]["sink_type"] == "cursor.execute"
        assert slices[0]["sink_category"] == "sql_injection"

    def test_python_pickle_deserialization_detected(self) -> None:
        code = """
import pickle
def vuln(data):
    return pickle.loads(data)
"""
        slices = self.slicer.slice_code(code, "python")
        assert len(slices) == 1
        assert slices[0]["sink_type"] == "pickle.loads"
        assert slices[0]["sink_category"] == "deserialization"

    def test_python_safe_json_not_flagged_as_sink(self) -> None:
        code = """
import json
def safe(user_input):
    return json.loads(user_input)
"""
        slices = self.slicer.slice_code(code, "python")
        assert len(slices) == 1
        assert slices[0]["sink_type"] is None

    def test_c_gnu_missing_return_type_not_truncated_to_if(self) -> None:
        code = """
setup_seccomp(const char *arch, char *dst, const char *src)
{
    int ret = 0;
    if (ret == 0) {
        strcpy(dst, src);
    } else if (arch != NULL) {
        ret = 1;
    }
    /* Padding to ensure snippet exceeds coverage threshold cleanly */
    if (ret != 0) {
        return ret;
    }
    return 0;
}
"""
        slices = self.slicer.slice_code(code, "c")
        assert len(slices) == 1
        assert slices[0]["function_name"] != "if"
        assert len(slices[0]["code"]) >= len(code.strip()) * 0.8
        assert slices[0]["sink_type"] == "strcpy"
        # `if (ret == 0)` must NOT falsely trigger `size_guard`
        assert "size_guard" not in slices[0]["sanitization_detail"]

    def test_python_parameterized_query_downgrades_risk(self) -> None:
        code = '''
def safe(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
'''
        slices = self.slicer.slice_code(code, "python")
        assert len(slices) == 1
        assert slices[0]["has_sanitization"] is True
        assert slices[0]["risk_level"] == "low"
