"""Integration tests for FastAPI Web Demo endpoints and CLI doctor command."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from vuln_audit.cli import build_parser
from vuln_audit.web.server import app

client = TestClient(app)


def test_web_index_health_and_samples() -> None:
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "VulnAudit-Agent" in r_index.text

    r_health = client.get("/api/v1/health")
    assert r_health.status_code == 200
    data = r_health.json()
    assert data["status"] == "ok"
    assert data["plugins"]["codeslicer"] is True

    r_samples = client.get("/api/v1/samples")
    assert r_samples.status_code == 200
    assert len(r_samples.json()) >= 4


def test_web_audit_all_builtin_samples_in_demo_mode() -> None:
    samples = client.get("/api/v1/samples").json()
    for s in samples:
        resp = client.post(
            "/api/v1/audit",
            json={
                "code": s["code"],
                "language": s["language"],
                "preset": "v4",
                "demo_mode": True,
            },
        )
        assert resp.status_code == 200, f"Failed on sample {s['id']}: {resp.text}"
        report = resp.json()
        assert report["vulnerable_count"] == 1
        assert report["total_slices"] >= 1

        # Verify SARIF export endpoint works on the returned report
        exp = client.post("/api/v1/export", json={"report": report, "format": "sarif"})
        assert exp.status_code == 200
        sarif = json.loads(exp.text)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 1


def test_web_upload_endpoint() -> None:
    resp = client.post(
        "/api/v1/audit/upload",
        files={"file": ("demo.py", b"import os\ndef run(x):\n    os.system(x)\n", "text/x-python")},
        data={"preset": "v4", "demo_mode": "true"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["target"] == "demo.py"
    assert body["vulnerable_count"] == 1


def test_cli_doctor_offline() -> None:
    parser = build_parser()
    args = parser.parse_args(["doctor", "--skip-network"])
    assert args.func(args) == 0
