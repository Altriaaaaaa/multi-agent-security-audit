"""Output formatters for Rich CLI tables, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from vuln_audit import __version__
from vuln_audit.schemas import AuditReport, FindingResult


def format_json(report: AuditReport) -> str:
    """Serialize AuditReport to pretty JSON."""
    return report.model_dump_json(indent=2)


def format_markdown(report: AuditReport) -> str:
    """Render AuditReport as a readable Markdown report suitable for PRs or docs."""
    lines: list[str] = [
        "# VulnAudit-Agent Security Report",
        "",
        f"- **Target**: `{report.target}`",
        f"- **Preset**: `{report.preset}` | **Model**: `{report.model or 'N/A'}`",
        f"- **Files Scanned**: {report.total_files} | **Functions Analyzed**: {report.total_slices}",
        f"- **Vulnerable**: **{report.vulnerable_count}** | **Safe**: {report.safe_count}",
        (
            f"- **LLM Usage**: {report.total_usage.calls} calls | "
            f"{report.total_usage.total_tokens} tokens | "
            f"{report.total_usage.latency_ms / 1000:.2f}s"
        ),
        "",
        "## Findings",
        "",
    ]

    if not report.findings:
        lines.append("_No functions analyzed._")
    else:
        lines.append("| File | Function | Lines | Verdict | CWE | Confidence | Method |")
        lines.append("|---|---|---:|:---:|---|---:|---|")
        for f in report.findings:
            verdict_badge = "🔴 VULN" if f.final_verdict == "vuln" else "🟢 SAFE"
            cwe = f.cwe_id or f.sink_category
            lines.append(
                f"| `{Path(f.file).name}` | `{f.function_name}` | {f.line_start}-{f.line_end} "
                f"| {verdict_badge} | `{cwe}` | {f.final_confidence:.2f} | `{f.final_method}` |"
            )

        vuln_items = [f for f in report.findings if f.final_verdict == "vuln"]
        if vuln_items:
            lines.extend(["", "### Vulnerability Details", ""])
            for idx, f in enumerate(vuln_items, 1):
                lines.append(
                    f"#### {idx}. `{f.function_name}` ({Path(f.file).name}:{f.line_start}-{f.line_end})"
                )
                lines.append(f"- **Category / CWE**: `{f.cwe_id or f.sink_category}` | **Sink**: `{f.sink_type or 'none (checklist path)'}`")
                lines.append(f"- **Confidence**: `{f.final_confidence:.2f}` | **Method**: `{f.final_method}`")
                if f.reasoning:
                    lines.append(f"- **Reasoning**: {f.reasoning}")
                if f.remediation:
                    lines.append(f"- **Remediation**: {f.remediation}")
                if f.checklist:
                    cl = f.checklist
                    lines.append(
                        f"- **6-Category Checklist**: "
                        f"MEMORY=`{cl.memory}`, INT=`{cl.integer}`, BOUND=`{cl.boundary}`, "
                        f"RACE=`{cl.concurrency}`, ERR=`{cl.error_paths}`, LOGIC=`{cl.logic}`"
                    )
                lines.append("")

    if report.sca_vulnerabilities:
        lines.extend(["## Supply Chain Vulnerabilities (SCA / OSV.dev)", ""])
        lines.append("| Package | Version | CVE | Severity | Fixed | Summary |")
        lines.append("|---|---|---|---|---|---|")
        for v in report.sca_vulnerabilities:
            lines.append(
                f"| `{v.package}` | `{v.version}` | `{v.cve_id}` | **{v.severity}** "
                f"| `{v.fixed_version or '-'}` | {v.summary[:80]} |"
            )
        lines.append("")

    return "\n".join(lines)


def _sarif_level(finding: FindingResult) -> str:
    if finding.risk_level == "high" or finding.final_confidence >= 0.8:
        return "error"
    if finding.final_confidence >= 0.5:
        return "warning"
    return "note"


def format_sarif(report: AuditReport) -> str:
    """Export vulnerable findings in SARIF 2.1.0 format (GitHub Code Scanning compatible)."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.final_verdict != "vuln":
            continue

        rule_id = f.cwe_id or f"VULN-{f.sink_category.upper()}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f.sink_category or rule_id,
                "shortDescription": {"text": f"Potential {f.sink_category} vulnerability ({rule_id})"},
                "properties": {"tags": ["security", "multi-agent-audit", f.language]},
            }

        start_line = f.line_numbers[0] if f.line_numbers else max(1, f.line_start)
        end_line = f.line_numbers[-1] if f.line_numbers else max(start_line, f.line_end)
        uri = Path(f.file).as_posix()

        msg_parts = [f.reasoning or f"Potential vulnerability in {f.function_name}"]
        if f.remediation:
            msg_parts.append(f"Remediation: {f.remediation}")

        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(f),
                "message": {"text": " ".join(msg_parts)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start_line, "endLine": end_line},
                        }
                    }
                ],
                "properties": {
                    "function": f.function_name,
                    "confidence": f.final_confidence,
                    "method": f.final_method,
                    "sink": f.sink_type or "none",
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnAudit-Agent",
                        "version": __version__,
                        "informationUri": "https://github.com/Altriaaaaaa/multi-agent-security-audit",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def render_terminal(report: AuditReport, console: Console | None = None) -> None:
    """Render a concise, colorful Rich summary in the terminal."""
    out = console or Console()
    out.print(
        Panel.fit(
            f"[bold cyan]VulnAudit-Agent[/bold cyan] v{__version__}  |  "
            f"Preset: [yellow]{report.preset}[/yellow]  |  Model: [magenta]{report.model or 'N/A'}[/magenta]\n"
            f"Target: {report.target}\n"
            f"Scanned: {report.total_files} file(s), {report.total_slices} function(s)  |  "
            f"[bold red]Vulnerable: {report.vulnerable_count}[/bold red]  |  "
            f"[bold green]Safe: {report.safe_count}[/bold green]  |  "
            f"Calls: {report.total_usage.calls} ({report.total_usage.total_tokens} tok, "
            f"{report.total_usage.latency_ms / 1000:.2f}s)",
            border_style="cyan",
        )
    )

    if report.findings:
        table = Table(show_header=True, header_style="bold")
        table.add_column("File", style="cyan")
        table.add_column("Function", style="white")
        table.add_column("Lines", justify="right")
        table.add_column("Verdict", justify="center")
        table.add_column("Sink / CWE", style="magenta")
        table.add_column("Conf", justify="right")
        table.add_column("Reasoning", max_width=56)

        for f in report.findings:
            verdict_str = "[bold red]VULN[/bold red]" if f.final_verdict == "vuln" else "[green]SAFE[/green]"
            label = f.cwe_id or f.sink_type or f.sink_category
            table.add_row(
                Path(f.file).name,
                f.function_name,
                f"{f.line_start}-{f.line_end}",
                verdict_str,
                label,
                f"{f.final_confidence:.2f}",
                (f.reasoning or "-")[:120],
            )
        out.print(table)

    if report.sca_vulnerabilities:
        sca_table = Table(title="Supply Chain Vulnerabilities (SCA)", header_style="bold red")
        sca_table.add_column("Package", style="cyan")
        sca_table.add_column("Version", style="yellow")
        sca_table.add_column("CVE", style="red")
        sca_table.add_column("Severity", style="magenta")
        sca_table.add_column("Fixed", style="green")
        for v in report.sca_vulnerabilities:
            sca_table.add_row(v.package, v.version, v.cve_id, v.severity, v.fixed_version or "-")
        out.print(sca_table)
