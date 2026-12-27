"""SCA (Software Composition Analysis) scanner powered by OSV.dev API with JSON caching."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import requests

from vuln_audit.utils.logger import setup_logger

logger = setup_logger()


class SCAScanner:
    """Scan dependency manifests (requirements.txt, pom.xml) for known CVEs via OSV.dev."""

    OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

    def __init__(self, cache_dir: str | Path = "./.cache/vuln_audit") -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_file = self.cache_dir / "osv_cache.json"
        self._cache: dict[str, Any] = self._load_cache()

    def scan(self, target_path: str | Path) -> list[dict[str, Any]]:
        """Scan a project directory or manifest file and return dependency vulnerabilities."""
        dependencies = self._parse_dependencies(Path(target_path))
        if not dependencies:
            logger.info("No dependency manifests found in %s", target_path)
            return []

        logger.info("Found %d dependencies, querying OSV.dev...", len(dependencies))
        results = self._query_with_cache(dependencies)
        logger.info("SCA complete: %d known vulnerabilities found", len(results))
        return results

    def scan_requirements_text(self, content: str) -> list[dict[str, Any]]:
        """Scan raw requirements.txt text (useful for Web API / snippet uploads)."""
        deps = self._parse_requirements_lines(content.splitlines())
        if not deps:
            return []
        return self._query_with_cache(deps)

    def _parse_dependencies(self, root: Path) -> list[dict[str, str]]:
        deps: list[dict[str, str]] = []
        if root.is_file():
            if root.name == "requirements.txt":
                return self._parse_requirements_lines(root.read_text(encoding="utf-8", errors="ignore").splitlines())
            if root.name == "pom.xml":
                return self._parse_pom(root)
            return []

        req_file = root / "requirements.txt"
        if req_file.is_file():
            deps.extend(
                self._parse_requirements_lines(req_file.read_text(encoding="utf-8", errors="ignore").splitlines())
            )
        pom_file = root / "pom.xml"
        if pom_file.is_file():
            deps.extend(self._parse_pom(pom_file))
        return deps

    @staticmethod
    def _parse_requirements_lines(lines: list[str]) -> list[dict[str, str]]:
        deps: list[dict[str, str]] = []
        for raw_line in lines:
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            for sep in ("==", ">=", "<=", "~=", "!=", ">"):
                if sep in line:
                    pkg, ver = line.split(sep, 1)
                    ver = ver.split(",")[0].strip()
                    if pkg.strip() and ver:
                        deps.append({"name": pkg.strip(), "version": ver, "ecosystem": "PyPI"})
                    break
        return deps

    @staticmethod
    def _parse_pom(pom_path: Path) -> list[dict[str, str]]:
        deps: list[dict[str, str]] = []
        content = pom_path.read_text(encoding="utf-8", errors="ignore")
        props = {m.group(1): m.group(2) for m in re.finditer(r"<([^>]+)>([^<]+)</\1>", content)}

        dep_pattern = re.compile(
            r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>",
            re.DOTALL,
        )
        for m in dep_pattern.finditer(content):
            group, artifact, ver = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
            if ver.startswith("${") and ver.endswith("}"):
                ver = props.get(ver[2:-1], ver)
            deps.append({"name": f"{group}:{artifact}", "version": ver, "ecosystem": "Maven"})
        return deps

    def _load_cache(self) -> dict[str, Any]:
        if self.cache_file.is_file():
            try:
                return json.loads(self.cache_file.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save_cache(self) -> None:
        try:
            self.cache_file.write_text(json.dumps(self._cache, indent=2), encoding="utf-8")
        except Exception as exc:
            logger.warning("Failed to save OSV cache: %s", exc)

    def _query_with_cache(self, deps: list[dict[str, str]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        uncached: list[dict[str, str]] = []
        now = time.time()

        for dep in deps:
            key = f"{dep['ecosystem']}:{dep['name']}:{dep['version']}"
            entry = self._cache.get(key)
            if entry is not None and (now - entry.get("_ts", 0) <= 86400):
                for v in entry.get("vulns", []):
                    results.append({"package": dep["name"], "version": dep["version"], **v})
            else:
                uncached.append(dep)

        if uncached:
            live = self._query_osv(uncached)
            live_idx: dict[str, list[dict[str, Any]]] = {}
            for r in live:
                live_idx.setdefault(r["package"], []).append(r)

            for dep in uncached:
                key = f"{dep['ecosystem']}:{dep['name']}:{dep['version']}"
                vulns_for_dep = live_idx.get(dep["name"], [])
                stripped = [
                    {k: v for k, v in item.items() if k not in ("package", "version")}
                    for item in vulns_for_dep
                ]
                self._cache[key] = {"_ts": now, "vulns": stripped}
                results.extend(vulns_for_dep)
            self._save_cache()

        return results

    def _query_osv(self, dependencies: list[dict[str, str]]) -> list[dict[str, Any]]:
        queries = [
            {
                "package": {"name": dep["name"], "ecosystem": dep.get("ecosystem", "PyPI")},
                "version": dep["version"],
            }
            for dep in dependencies
        ]
        if not queries:
            return []

        try:
            resp = requests.post(self.OSV_BATCH_URL, json={"queries": queries}, timeout=20)
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            logger.warning("OSV API query failed (offline or rate-limited): %s", exc)
            return []

        results: list[dict[str, Any]] = []
        for i, result in enumerate(data.get("results", [])):
            if i >= len(dependencies):
                break
            dep = dependencies[i]
            for vuln in result.get("vulns", []):
                aliases = vuln.get("aliases", [])
                cve_id = aliases[0] if aliases else vuln.get("id", "N/A")
                severity = vuln.get("database_specific", {}).get("severity", "UNKNOWN")
                cvss_score = None
                for sev in vuln.get("severity", []):
                    if sev.get("type") == "CVSS_V3":
                        cvss_score = sev.get("score")
                        break
                refs = vuln.get("references", [])
                results.append(
                    {
                        "package": dep["name"],
                        "version": dep["version"],
                        "ecosystem": dep.get("ecosystem", ""),
                        "cve_id": cve_id,
                        "summary": str(vuln.get("summary", ""))[:200],
                        "severity": severity,
                        "cvss_score": cvss_score,
                        "fixed_version": self._extract_fixed(vuln),
                        "url": refs[0].get("url", "") if refs else "",
                    }
                )
        return results

    @staticmethod
    def _extract_fixed(vuln: dict[str, Any]) -> str:
        for affected in vuln.get("affected", []):
            for r in affected.get("ranges", []):
                for event in r.get("events", []):
                    if "fixed" in event:
                        return str(event["fixed"])
        return ""
