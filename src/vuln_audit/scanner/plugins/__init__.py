"""Optional external SAST tool plugins (Semgrep, CodeQL) with graceful degradation."""

from vuln_audit.scanner.plugins.codeql_runner import is_codeql_available, run_codeql_batch
from vuln_audit.scanner.plugins.semgrep_runner import is_semgrep_available, run_semgrep_batch

__all__ = [
    "is_codeql_available",
    "run_codeql_batch",
    "is_semgrep_available",
    "run_semgrep_batch",
]
