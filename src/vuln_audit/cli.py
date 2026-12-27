"""Unified CLI for VulnAudit-Agent: `vuln-audit scan | doctor | web`."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from vuln_audit import __version__
from vuln_audit.config import load_config
from vuln_audit.engine import AuditEngine
from vuln_audit.llm.openai_compat import create_llm_client
from vuln_audit.pipeline.presets import PRESETS
from vuln_audit.reporting.formatters import (
    format_json,
    format_markdown,
    format_sarif,
    render_terminal,
)
from vuln_audit.scanner.plugins.codeql_runner import is_codeql_available
from vuln_audit.scanner.plugins.semgrep_runner import is_semgrep_available
from vuln_audit.utils.logger import setup_logger


def _cmd_scan(args: argparse.Namespace) -> int:
    overrides: dict = {}
    if args.model:
        overrides.setdefault("llm", {})["model"] = args.model
    if args.base_url:
        overrides.setdefault("llm", {})["base_url"] = args.base_url
    if args.provider:
        overrides.setdefault("llm", {})["provider"] = args.provider
    if args.thinking:
        overrides.setdefault("llm", {})["thinking"] = args.thinking

    cfg = load_config(config_path=args.config, overrides=overrides or None)
    tools = [t.strip() for t in args.tools.split(",") if t.strip()]

    engine = AuditEngine(
        config=cfg,
        preset=args.preset,
        tools=tools,
        use_cache=not args.no_cache,
        enable_rag=args.enable_rag,
    )

    if args.stdin:
        code = sys.stdin.read()
        report = engine.audit_code(code, language=args.lang, file_label="<stdin>")
    else:
        if not args.target:
            print("Error: provide a file/directory target or pass --stdin.", file=sys.stderr)
            return 2
        report = engine.audit_path(args.target, run_sca=args.sca)

    fmt = args.format.lower()
    if fmt == "json":
        text = format_json(report)
    elif fmt == "markdown":
        text = format_markdown(report)
    elif fmt == "sarif":
        text = format_sarif(report)
    else:
        text = ""

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text or format_json(report), encoding="utf-8")
        Console(stderr=True).print(f"[green]Report saved to {out_path}[/green]")
    elif fmt != "terminal":
        print(text)

    if fmt == "terminal" or args.output:
        render_terminal(report)

    return 1 if (args.fail_on_vuln and report.vulnerable_count > 0) else 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    console = Console()
    cfg = load_config(config_path=args.config)
    llm_cfg = cfg.resolve_llm_settings()

    table = Table(title=f"VulnAudit-Agent v{__version__} Environment Doctor")
    table.add_column("Component", style="cyan")
    table.add_column("Status", justify="center")
    table.add_column("Detail")

    table.add_row("CodeSlicer (tree-sitter C/Py)", "[green]OK[/green]", "Built-in zero-dependency AST scanner")
    table.add_row(
        "Semgrep Plugin (optional)",
        "[green]READY[/green]" if is_semgrep_available() else "[yellow]NOT INSTALLED[/yellow]",
        "Optional external SAST (--tools codeslicer,semgrep)",
    )
    table.add_row(
        "CodeQL Plugin (optional)",
        "[green]READY[/green]" if is_codeql_available() else "[yellow]NOT INSTALLED[/yellow]",
        "Optional external SAST (--tools codeslicer,codeql)",
    )

    try:
        import chromadb  # noqa: F401

        rag_status = "[green]INSTALLED[/green]"
    except ImportError:
        rag_status = "[yellow]OPTIONAL[/yellow]"
    table.add_row("RAG Extra (ChromaDB)", rag_status, r"Disabled by default (pip install -e '.\[rag]')")

    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401

        web_status = "[green]READY[/green]"
    except ImportError:
        web_status = "[yellow]MISSING[/yellow]"
    table.add_row("Web Demo (FastAPI + Uvicorn)", web_status, "Run `vuln-audit web` to launch UI")

    # LLM connectivity check
    if llm_cfg.provider == "openai" and not llm_cfg.api_key:
        table.add_row(
            "LLM Provider",
            "[red]NO API KEY[/red]",
            f"provider={llm_cfg.provider}, model={llm_cfg.model} (set DEEPSEEK_API_KEY / OPENAI_API_KEY)",
        )
    elif args.skip_network:
        table.add_row(
            "LLM Provider",
            "[cyan]CONFIGURED[/cyan]",
            f"provider={llm_cfg.provider}, model={llm_cfg.model}, base_url={llm_cfg.base_url}",
        )
    else:
        try:
            client = create_llm_client(cfg)
            healthy = client.check_health()
            table.add_row(
                "LLM Provider",
                "[green]CONNECTED[/green]" if healthy else "[red]UNREACHABLE[/red]",
                f"provider={llm_cfg.provider}, model={llm_cfg.model}",
            )
        except Exception as exc:
            table.add_row("LLM Provider", "[red]ERROR[/red]", str(exc))

    console.print(table)
    return 0


def _cmd_web(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("Web dependencies not installed. Run: pip install -e '.[web]'", file=sys.stderr)
        return 1

    print(f"Starting VulnAudit-Agent Web Demo at http://{args.host}:{args.port} (API docs: /docs)")
    uvicorn.run("vuln_audit.web.server:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln-audit",
        description="VulnAudit-Agent — Tool-Aware Multi-Agent Zero-Shot Code Security Auditor",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Audit a source file, project directory, or stdin snippet")
    p_scan.add_argument("target", nargs="?", help="Path to source file or directory")
    p_scan.add_argument("--stdin", action="store_true", help="Read source code from stdin")
    p_scan.add_argument("--lang", default="c", choices=["c", "python", "java"], help="Language for --stdin")
    p_scan.add_argument("--preset", default="v4", choices=sorted(PRESETS.keys()), help="Pipeline preset (default: v4)")
    p_scan.add_argument("--tools", default="codeslicer", help="Comma-separated tools: codeslicer,semgrep,codeql")
    p_scan.add_argument("--sca", action="store_true", help="Run OSV.dev SCA dependency scan")
    p_scan.add_argument("--enable-rag", action="store_true", help="Enable optional RAG augmentation")
    p_scan.add_argument("--no-cache", action="store_true", help="Disable JSON result cache")
    p_scan.add_argument("--format", default="terminal", choices=["terminal", "json", "markdown", "sarif"])
    p_scan.add_argument("-o", "--output", help="Write formatted report to file")
    p_scan.add_argument("--config", help="Path to config.yaml")
    p_scan.add_argument("--provider", choices=["openai", "ollama"], help="Override LLM provider")
    p_scan.add_argument("--model", help="Override LLM model ID (e.g. deepseek-flash, deepseek-v4-pro)")
    p_scan.add_argument("--base-url", help="Override OpenAI-compatible base URL")
    p_scan.add_argument("--thinking", choices=["enabled", "disabled"], help="Toggle model thinking mode")
    p_scan.add_argument("--fail-on-vuln", action="store_true", help="Exit with code 1 if vulnerabilities found (CI gate)")
    p_scan.set_defaults(func=_cmd_scan)

    # doctor
    p_doc = sub.add_parser("doctor", help="Check local dependencies, plugins, and LLM connectivity")
    p_doc.add_argument("--config", help="Path to config.yaml")
    p_doc.add_argument("--skip-network", action="store_true", help="Skip live LLM API connectivity probe")
    p_doc.set_defaults(func=_cmd_doctor)

    # web
    p_web = sub.add_parser("web", help="Launch FastAPI + single-page HTML Web Demo")
    p_web.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    p_web.add_argument("--reload", action="store_true", help="Auto-reload server on code changes")
    p_web.set_defaults(func=_cmd_web)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.verbose:
        setup_logger("vuln_audit", logging.DEBUG)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
