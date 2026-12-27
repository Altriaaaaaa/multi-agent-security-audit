"""FastAPI REST API & Web Demo server for VulnAudit-Agent."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from vuln_audit import __version__
from vuln_audit.config import load_config
from vuln_audit.engine import AuditEngine
from vuln_audit.llm.base import BaseLLMClient
from vuln_audit.llm.openai_compat import create_llm_client
from vuln_audit.pipeline.presets import PRESETS
from vuln_audit.reporting.formatters import format_json, format_markdown, format_sarif
from vuln_audit.scanner.plugins.codeql_runner import is_codeql_available
from vuln_audit.scanner.plugins.semgrep_runner import is_semgrep_available
from vuln_audit.scanner.sca_scanner import SCAScanner
from vuln_audit.schemas import AuditReport, SCAVulnerability
from vuln_audit.utils.file_utils import detect_language

_STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="VulnAudit-Agent API",
    description="Tool-Aware Multi-Agent Zero-Shot Code Security Auditor (C/C++/Python)",
    version=__version__,
)


class BuiltinSample(BaseModel):
    id: str
    title: str
    language: str
    tag: str
    description: str
    code: str


BUILTIN_SAMPLES: list[BuiltinSample] = [
    BuiltinSample(
        id="c_bof",
        title="C 缓冲区溢出 (Sink 路径)",
        language="c",
        tag="CWE-120",
        description="经典 strcpy 无边界拷贝，展示 CodeSlicer 命中高危 Sink → A1 路由 → A2 confirm_it 确认。",
        code="""#include <stdio.h>
#include <string.h>

void copy_user_input(const char *user_input) {
    char buf[64];
    strcpy(buf, user_input);
    printf("Copied: %s\\n", buf);
}
""",
    ),
    BuiltinSample(
        id="c_uaf_nosink",
        title="C 逻辑越界 & 生命周期缺陷 (无 Sink Checklist 路径)",
        language="c",
        tag="CWE-787",
        description="无标准 libc 危险函数调用，静态工具全沉默，展示 A1 路由至 full 窗口 + 六类 Checklist 捕获 Off-by-one 越界写。",
        code="""#include <stddef.h>

int copy_records(const int *src, int *dst, size_t capacity, size_t count) {
    if (!src || !dst) return -1;
    if (count > capacity) return -1;
    /* Off-by-one bug: i <= count writes one element past dst[capacity - 1] */
    for (size_t i = 0; i <= count; i++) {
        dst[i] = src[i];
    }
    return 0;
}
""",
    ),
    BuiltinSample(
        id="c_blind_spot",
        title="C 安全 memcpy + 盲区空指针 (A3 翻案场景)",
        language="c",
        tag="CWE-476",
        description="memcpy 使用 sizeof 固定结构体本身安全，但函数其余部分存在未判空解引用，展示 A3 盲区扫描与冲突仲裁。",
        code="""#include <stdlib.h>
#include <string.h>

typedef struct { int type; int len; } Header;

int parse_packet(const Header *src, int extra) {
    Header local;
    memcpy(&local, src, sizeof(Header));
    int *buf = (int *)malloc(extra * sizeof(int));
    /* Missing NULL check on malloc return and potential integer overflow in extra * sizeof(int) */
    buf[0] = local.type;
    int val = buf[0];
    free(buf);
    return val;
}
""",
    ),
    BuiltinSample(
        id="py_cmdi",
        title="Python 命令注入 (AST Sink 检测)",
        language="python",
        tag="CWE-78",
        description="Python os.system 拼接用户输入，展示修复后的 Python AST call/attribute 检测与多 Agent 推理。",
        code="""import os

def ping_host(hostname: str) -> int:
    # Unvalidated user input passed to shell
    cmd = f"ping -c 1 {hostname}"
    return os.system(cmd)
""",
    ),
]


class DemoMockLLMClient(BaseLLMClient):
    """Deterministic offline demo client so users can inspect the full V4 pipeline without an API key."""

    model = "demo-offline-simulator"

    def __init__(self) -> None:
        self._calls = 0

    def get_usage_snapshot(self) -> dict[str, Any]:
        return {
            "calls": self._calls,
            "prompt_tokens": self._calls * 320,
            "completion_tokens": self._calls * 95,
            "total_tokens": self._calls * 415,
            "latency_ms": float(self._calls * 18),
        }

    def check_health(self) -> bool:
        return True

    def generate(
        self,
        prompt: str,
        *,
        system: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> str:
        self._calls += 1
        if "static analysis tool integrator" in prompt:
            has_sink = "Sink: none" not in prompt
            if has_sink:
                return json.dumps(
                    {
                        "initial_verdict": "suspicious",
                        "confidence": 0.85,
                        "window_suggestion": "medium",
                        "blind_spot_risk": "high",
                        "reasoning": "Static tool flagged a sensitive sink; route to Agent2 focused verification and keep Agent3 ready for blind spots.",
                    }
                )
            return json.dumps(
                {
                    "initial_verdict": "suspicious",
                    "confidence": 0.65,
                    "window_suggestion": "full",
                    "blind_spot_risk": "high",
                    "reasoning": "No standard sink detected; static tools cannot rule out logic/memory/concurrency defects. Route to full 6-category checklist.",
                }
            )

        if "vulnerability analysis arbiter" in prompt:
            return json.dumps(
                {
                    "winner": "agent3",
                    "final_verdict": "vuln",
                    "confidence": 0.86,
                    "reasoning": "Agent3 identified a concrete unguarded allocation/dereference outside Agent2's sink focus.",
                }
            )

        if "blind-spot scanner" in prompt:
            if "malloc(" in prompt and "if (!buf)" not in prompt and "buf == NULL" not in prompt:
                return json.dumps(
                    {
                        "has_vulnerability": True,
                        "cwe_type": "CWE-476",
                        "confidence": 0.86,
                        "line_numbers": [9, 11],
                        "reasoning": "UAF=NO INT=YES BOUND=NO RACE=NO ERR=YES LOGIC=NO | Outside memcpy focus: malloc(extra * sizeof(int)) lacks overflow & NULL check before buf[0] write.",
                        "remediation": "Validate `extra > 0`, guard against multiplication overflow, and check `buf != NULL` before dereferencing.",
                    }
                )
            return json.dumps({"no_findings": True})

        if "CHECK EACH CATEGORY" in prompt:
            if "i <= count" in prompt or "Off-by-one" in prompt:
                return json.dumps(
                    {
                        "verdict": "vulnerable",
                        "confidence": 0.91,
                        "cwe_type": "CWE-787",
                        "line_numbers": [7, 8],
                        "reasoning": "UAF=NO INT=NO BOUND=YES RACE=NO ERR=NO LOGIC=YES | Loop condition `i <= count` writes one element past `dst[capacity - 1]` when `count == capacity` (off-by-one out-of-bounds write).",
                        "remediation": "Change loop condition from `i <= count` to `i < count`.",
                    }
                )
            return json.dumps(
                {
                    "verdict": "safe",
                    "confidence": 0.82,
                    "cwe_type": "",
                    "line_numbers": [],
                    "reasoning": "UAF=NO INT=NO BOUND=NO RACE=NO ERR=NO LOGIC=NO | No concrete vulnerability path identified in offline demo mode.",
                    "remediation": "",
                }
            )

        # Agent2 focused sink verifier or SinglePass
        if "sizeof(Header)" in prompt and "memcpy(&local, src, sizeof(Header))" in prompt:
            return json.dumps(
                {
                    "verdict": "safe",
                    "confidence": 0.88,
                    "cwe_type": "",
                    "line_numbers": [],
                    "reasoning": "The flagged memcpy copies a fixed-size struct using compile-time constant sizeof(Header).",
                    "remediation": "",
                }
            )
        if any(tok in prompt for tok in ("strcpy(", "os.system(", "eval(", "pickle.loads(")):
            cwe = "CWE-120" if "strcpy(" in prompt else "CWE-78" if "os.system(" in prompt else "CWE-94"
            return json.dumps(
                {
                    "verdict": "vulnerable",
                    "has_vulnerability": True,
                    "confidence": 0.93,
                    "cwe_type": cwe,
                    "line_numbers": [6],
                    "reasoning": f"Concrete exploit path: untrusted input flows directly into high-risk sink without effective bounds/shell sanitization ({cwe}).",
                    "remediation": "Replace unsafe sink with bounded/parameterized API (e.g., snprintf/strncpy or subprocess.run with list arguments).",
                }
            )
        return json.dumps(
            {
                "verdict": "safe",
                "has_vulnerability": False,
                "confidence": 0.78,
                "cwe_type": "",
                "line_numbers": [],
                "reasoning": "No exploitable sink path confirmed in offline demo mode.",
                "remediation": "",
            }
        )


class AuditRequest(BaseModel):
    code: str = Field(..., min_length=1, description="Source code to audit")
    language: str = Field(default="c", description="c | python | java")
    preset: str = Field(default="v4", description="v4 | v4_ci | fast | v1 | v2 | v3")
    tools: list[str] = Field(default_factory=lambda: ["codeslicer"])
    provider: str = Field(default="openai")
    base_url: str = Field(default="https://api.deepseek.com")
    model: str = Field(default="deepseek-flash")
    thinking: str | None = Field(default="disabled")
    api_key: str = Field(default="")
    use_cache: bool = Field(default=True)
    demo_mode: bool = Field(default=False, description="Run deterministic offline simulator without API key")
    requirements_txt: str = Field(default="", description="Optional requirements.txt content for SCA")


class ExportRequest(BaseModel):
    report: AuditReport
    format: str = Field(default="sarif", description="sarif | markdown | json")


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    html_file = _STATIC_DIR / "index.html"
    if not html_file.is_file():
        raise HTTPException(status_code=500, detail="Web UI asset index.html missing")
    return HTMLResponse(html_file.read_text(encoding="utf-8"))


@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    cfg = load_config()
    llm_cfg = cfg.resolve_llm_settings()
    return {
        "status": "ok",
        "version": __version__,
        "presets": sorted(PRESETS.keys()),
        "plugins": {
            "codeslicer": True,
            "semgrep": is_semgrep_available(),
            "codeql": is_codeql_available(),
        },
        "server_api_key_configured": bool(llm_cfg.api_key),
        "default_provider": llm_cfg.provider,
        "default_model": llm_cfg.model,
        "default_base_url": llm_cfg.base_url,
    }


@app.get("/api/v1/samples", response_model=list[BuiltinSample])
def get_samples() -> list[BuiltinSample]:
    return BUILTIN_SAMPLES


@app.post("/api/v1/audit", response_model=AuditReport)
def audit_snippet(req: AuditRequest) -> AuditReport:
    if req.preset not in PRESETS:
        raise HTTPException(status_code=400, detail=f"Unknown preset: {req.preset}")

    cfg = load_config()
    client: BaseLLMClient
    if req.demo_mode:
        client = DemoMockLLMClient()
    else:
        overrides: dict[str, Any] = {
            "llm": {
                "provider": req.provider,
                "base_url": req.base_url,
                "model": req.model,
                "thinking": req.thinking,
            }
        }
        if req.api_key.strip():
            overrides["llm"]["api_key"] = req.api_key.strip()
        cfg = load_config(overrides=overrides)
        try:
            client = create_llm_client(cfg)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    engine = AuditEngine(
        config=cfg,
        client=client,
        preset=req.preset,
        tools=req.tools,
        use_cache=req.use_cache and not req.demo_mode,
    )
    report = engine.audit_code(req.code, language=req.language, file_label=f"snippet.{ 'py' if req.language == 'python' else 'c' }")

    if req.requirements_txt.strip():
        sca = SCAScanner(cache_dir=cfg.cache.cache_dir)
        vulns = sca.scan_requirements_text(req.requirements_txt)
        report.sca_vulnerabilities = [SCAVulnerability.model_validate(v) for v in vulns]

    return report


@app.post("/api/v1/audit/upload", response_model=AuditReport)
async def audit_uploaded_file(
    file: UploadFile = File(...),
    preset: str = Form("v4"),
    demo_mode: bool = Form(False),
    provider: str = Form("openai"),
    base_url: str = Form("https://api.deepseek.com"),
    model: str = Form("deepseek-flash"),
    api_key: str = Form(""),
) -> AuditReport:
    filename = file.filename or "upload.c"
    lang = detect_language(filename)
    if not lang:
        raise HTTPException(status_code=400, detail=f"Unsupported file extension: {filename}")
    raw_bytes = await file.read()
    code = raw_bytes.decode("utf-8", errors="replace")

    req = AuditRequest(
        code=code,
        language=lang,
        preset=preset,
        demo_mode=demo_mode,
        provider=provider,
        base_url=base_url,
        model=model,
        api_key=api_key,
    )
    report = audit_snippet(req)
    report.target = filename
    for f in report.findings:
        f.file = filename
    return report


@app.post("/api/v1/export")
def export_report(req: ExportRequest) -> PlainTextResponse:
    fmt = req.format.lower()
    if fmt == "sarif":
        return PlainTextResponse(format_sarif(req.report), media_type="application/sarif+json")
    if fmt == "markdown":
        return PlainTextResponse(format_markdown(req.report), media_type="text/markdown")
    if fmt == "json":
        return PlainTextResponse(format_json(req.report), media_type="application/json")
    raise HTTPException(status_code=400, detail=f"Unsupported export format: {req.format}")
