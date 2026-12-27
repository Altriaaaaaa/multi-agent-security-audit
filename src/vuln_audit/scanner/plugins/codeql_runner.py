"""Optional CodeQL plugin — auto-detects CLI and gracefully degrades when unavailable."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

_CODEQL_LINE_OFFSET = 8
_WRAP_HEADER = (
    "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
    "#include <unistd.h>\n#include <fcntl.h>\n#include <stdint.h>\n"
    "#include <stddef.h>\n\n"
)


def find_codeql_binary() -> str | None:
    """Return path to `codeql` binary if installed on PATH."""
    return shutil.which("codeql")


def is_codeql_available() -> bool:
    return find_codeql_binary() is not None


def _parse_sarif(sarif_path: Path) -> dict[str, list[dict[str, Any]]]:
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    results: dict[str, list[dict[str, Any]]] = {}
    for run in data.get("runs", []):
        for r in run.get("results", []):
            rule_id = r.get("ruleId", "?")
            message = r.get("message", {}).get("text", "")
            level = r.get("level", "warning")
            for loc in r.get("locations", []):
                phys = loc.get("physicalLocation", {})
                artifact = phys.get("artifactLocation", {}).get("uri", "")
                region = phys.get("region", {})
                raw_line = region.get("startLine", 1)
                adjusted_line = max(1, (raw_line or 1) - _CODEQL_LINE_OFFSET)
                results.setdefault(artifact, []).append(
                    {
                        "rule": rule_id,
                        "message": message[:200],
                        "line": adjusted_line,
                        "column": region.get("startColumn"),
                        "level": level,
                        "source": "codeql",
                    }
                )
    return results


def run_codeql_batch(
    snippets: list[tuple[str, str]],
    work_dir: str | None = None,
) -> list[list[dict[str, Any]]] | None:
    """Run CodeQL (--build-mode=none) on C snippets. Returns None if CLI is unavailable."""
    codeql_bin = find_codeql_binary()
    if codeql_bin is None:
        logger.debug("CodeQL CLI not found on PATH — skipping optional CodeQL plugin")
        return None

    c_indices = [i for i, (_, lang) in enumerate(snippets) if lang == "c"]
    if not c_indices:
        return [[] for _ in snippets]

    tmp = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="codeql_"))
    tmp.mkdir(parents=True, exist_ok=True)
    cleanup = work_dir is None
    db_dir = tmp / "db"
    sarif_out = tmp / "results.sarif"

    file_map: dict[str, int] = {}
    for idx in c_indices:
        code, _ = snippets[idx]
        wrapped = _WRAP_HEADER + code
        h = hashlib.sha256(wrapped.encode("utf-8")).hexdigest()[:12]
        fname = f"fn_{idx}_{h}.c"
        (tmp / fname).write_text(wrapped, encoding="utf-8")
        file_map[fname] = idx

    all_findings: dict[str, list[dict[str, Any]]] = {}
    try:
        create = subprocess.run(
            [
                codeql_bin, "database", "create", str(db_dir),
                "--language=cpp", f"--source-root={tmp}",
                "--build-mode=none", "--overwrite",
            ],
            capture_output=True, text=True, timeout=120, cwd=str(tmp),
        )
        if create.returncode == 0:
            analyze = subprocess.run(
                [
                    codeql_bin, "database", "analyze", str(db_dir),
                    "codeql/cpp-queries", "--format=sarif-latest", f"--output={sarif_out}",
                ],
                capture_output=True, text=True, timeout=300, cwd=str(tmp),
            )
            if analyze.returncode == 0 and sarif_out.is_file():
                all_findings = _parse_sarif(sarif_out)
    except Exception as exc:
        logger.warning("CodeQL execution failed: %s", exc)

    results: list[list[dict[str, Any]]] = [[] for _ in snippets]
    for fname, findings in all_findings.items():
        idx = file_map.get(Path(fname).name)
        if idx is not None:
            results[idx] = findings

    if cleanup:
        shutil.rmtree(tmp, ignore_errors=True)
    return results
