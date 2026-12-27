"""Optional Semgrep plugin — auto-detects CLI and gracefully degrades when unavailable."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from vuln_audit.utils.logger import setup_logger

logger = setup_logger()

PYTHON_RULESETS = ["p/python", "p/bandit", "p/secrets"]


def _utf8_env() -> dict[str, str]:
    return {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}


@lru_cache(maxsize=1)
def _check_semgrep_runtime(binary: str) -> bool:
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=8,
            encoding="utf-8",
            errors="replace",
            env=_utf8_env(),
        )
        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            logger.warning(
                "Semgrep binary found at %s but failed health check (rc=%d): %s",
                binary,
                proc.returncode,
                err_tail[-1] if err_tail else "unknown error",
            )
            return False
        return True
    except Exception as exc:
        logger.warning("Semgrep health check failed: %s", exc)
        return False


def is_semgrep_available() -> bool:
    """Return True if `semgrep` binary is installed AND passes `--version` runtime check."""
    binary = shutil.which("semgrep")
    if not binary:
        return False
    return _check_semgrep_runtime(binary)


def run_semgrep_batch(
    snippets: list[tuple[str, str]],
    work_dir: str | None = None,
) -> list[list[dict[str, Any]]] | None:
    """Run Semgrep on Python snippets. Returns None if Semgrep CLI is not installed."""
    if not is_semgrep_available():
        logger.debug("Semgrep CLI not found on PATH — skipping optional Semgrep plugin")
        return None

    py_indices = [i for i, (_, lang) in enumerate(snippets) if lang == "python"]
    if not py_indices:
        return [[] for _ in snippets]

    tmp = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="sg_"))
    tmp.mkdir(parents=True, exist_ok=True)
    cleanup = work_dir is None

    file_map: dict[str, int] = {}
    for idx in py_indices:
        code, _ = snippets[idx]
        wrapped = code.strip() or "pass"
        h = hashlib.sha256(wrapped.encode("utf-8")).hexdigest()[:12]
        fname = f"fn_{idx}_{h}.py"
        (tmp / fname).write_text(wrapped, encoding="utf-8")
        file_map[fname] = idx

    results: list[list[dict[str, Any]]] = [[] for _ in snippets]
    for ruleset in PYTHON_RULESETS:
        try:
            proc = subprocess.run(
                ["semgrep", "scan", "--config", ruleset, "--json", "--no-git-ignore", str(tmp)],
                capture_output=True,
                text=True,
                timeout=120,
                cwd=str(tmp),
                encoding="utf-8",
                errors="replace",
                env=_utf8_env(),
            )
            if proc.returncode > 1 or (proc.returncode != 0 and not (proc.stdout or "").strip()):
                err_tail = (proc.stderr or "").strip().splitlines()
                logger.warning(
                    "Semgrep %s exited %d: %s",
                    ruleset,
                    proc.returncode,
                    err_tail[-1] if err_tail else "empty output",
                )
                continue
            data = json.loads(proc.stdout or "{}")
            for r in data.get("results", []):
                fname = Path(r.get("path", "")).name
                idx = file_map.get(fname)
                if idx is not None:
                    results[idx].append(
                        {
                            "rule": r.get("check_id", "?"),
                            "message": r.get("extra", {}).get("message", "")[:200],
                            "line": r.get("start", {}).get("line"),
                            "severity": r.get("extra", {}).get("severity", "WARNING"),
                            "source": "semgrep",
                        }
                    )
        except Exception as exc:
            logger.warning("Semgrep %s failed: %s", ruleset, exc)

    if cleanup:
        shutil.rmtree(tmp, ignore_errors=True)
    return results
