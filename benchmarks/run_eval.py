"""Reproducible stratified benchmark runner with automatic CSV + JSON report logging.

Usage:
    python benchmarks/run_eval.py --dataset bigvul --preset v4 --limit 200
    python benchmarks/run_eval.py --dataset primevul --preset v4 --limit 200
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from vuln_audit.config import load_config
from vuln_audit.llm.openai_compat import create_llm_client
from vuln_audit.pipeline.orchestrator import get_params, run_pipeline
from vuln_audit.scanner.code_slicer import CodeSlicer

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
REPORTS_DIR = REPO_ROOT / "reports"


def load_dataset(name: str, limit: int) -> list[dict[str, Any]]:
    """Load stratified (1:1 vuln/safe) samples from local benchmark files."""
    half = limit // 2
    if name == "primevul":
        csv_path = DATA_DIR / "primevul_test.csv"
        if not csv_path.is_file():
            raise FileNotFoundError(
                f"Missing {csv_path}. Download PrimeVul test split and place it at data/primevul_test.csv."
            )
        csv.field_size_limit(min(sys.maxsize, 10**7))
        vuln, safe = [], []
        with csv_path.open(encoding="utf-8", errors="replace") as fh:
            for row in csv.DictReader(fh):
                t = int(row.get("target", "0"))
                item = {
                    "code": row.get("code", ""),
                    "label": "vuln" if t == 1 else "safe",
                    "cwe": row.get("cwe", ""),
                    "language": "c",
                }
                if t == 1 and len(vuln) < half:
                    vuln.append(item)
                elif t == 0 and len(safe) < half:
                    safe.append(item)
                if len(vuln) >= half and len(safe) >= half:
                    break
        return vuln + safe

    json_map = {
        "bigvul": DATA_DIR / "bigvul_clean_200.json",
        "juliet": DATA_DIR / "juliet_test_set.json",
        "d2a": DATA_DIR / "d2a_test_set.json",
        "self": DATA_DIR / "test_set.json",
    }
    path = json_map[name]
    raw = json.loads(path.read_text(encoding="utf-8"))
    vuln, safe = [], []
    for row in raw:
        is_v = row.get("label") == "vuln" or row.get("has_vulnerability") is True
        item = {
            "code": row.get("code", ""),
            "label": "vuln" if is_v else "safe",
            "cwe": row.get("cwe", row.get("cwe_id", "")),
            "language": row.get("language", "c"),
        }
        if is_v and len(vuln) < half:
            vuln.append(item)
        elif not is_v and len(safe) < half:
            safe.append(item)
    return vuln + safe


def compute_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    valid = [r for r in rows if r.get("verdict") in ("vuln", "safe")]
    tp = sum(1 for r in valid if r["label"] == "vuln" and r["verdict"] == "vuln")
    fp = sum(1 for r in valid if r["label"] == "safe" and r["verdict"] == "vuln")
    fn = sum(1 for r in valid if r["label"] == "vuln" and r["verdict"] == "safe")
    tn = sum(1 for r in valid if r["label"] == "safe" and r["verdict"] == "safe")
    p = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * rec / (p + rec) if (p + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "n": len(valid),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(p, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run reproducible stratified benchmark evaluation")
    parser.add_argument("--dataset", required=True, choices=["primevul", "bigvul", "juliet", "d2a", "self"])
    parser.add_argument("--preset", default="v4")
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--config", help="Path to config.yaml")
    parser.add_argument("--model", help="Override model ID (e.g. deepseek-flash, deepseek-v4-pro)")
    parser.add_argument("--thinking", choices=["enabled", "disabled"], help="Toggle thinking mode")
    parser.add_argument("--workers", type=int, default=1, help="Concurrent LLM workers (default: 1)")
    parser.add_argument("--output-dir", default=str(REPORTS_DIR))
    args = parser.parse_args()

    overrides: dict[str, Any] = {}
    if args.model:
        overrides.setdefault("llm", {})["model"] = args.model
    if args.thinking:
        overrides.setdefault("llm", {})["thinking"] = args.thinking
    cfg = load_config(config_path=args.config, overrides=overrides or None)
    client = create_llm_client(cfg)
    params = get_params(args.preset)
    samples = load_dataset(args.dataset, args.limit)

    print(
        f"Running {args.dataset} (n={len(samples)}) | preset={args.preset} "
        f"| model={client.model} | workers={args.workers}"
    )
    rows: list[dict[str, Any]] = []
    t0 = time.time()

    def _run_one(idx: int, sample: dict[str, Any]) -> dict[str, Any]:
        slicer = CodeSlicer()
        slices = slicer.slice_code(sample["code"], sample["language"])
        if not slices or not slices[0].get("code"):
            return {"index": idx, "label": sample["label"], "sink": "none", "verdict": "skip"}
        sd = slices[0]
        t_item = time.time()
        res = run_pipeline(sd, client, params, use_cache=False)
        return {
            "index": idx,
            "label": sample["label"],
            "cwe": sample.get("cwe", ""),
            "sink": sd.get("sink_type") or "none",
            "risk": sd.get("risk_level", ""),
            "verdict": res.get("final_verdict", "safe"),
            "method": res.get("final_method", ""),
            "confidence": res.get("final_confidence", 0.0),
            "calls": res.get("_llm_calls", 0),
            "time_s": round(time.time() - t_item, 2),
            "window": res.get("_window_suggestion", ""),
            "a3_ran": res.get("_agent3_raw") is not None,
        }

    if args.workers > 1:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(_run_one, idx, s) for idx, s in enumerate(samples, 1)]
            done = 0
            for fut in as_completed(futs):
                rows.append(fut.result())
                done += 1
                if done % 20 == 0:
                    print(f"  [{done}/{len(samples)}] elapsed={time.time() - t0:.1f}s")
        rows.sort(key=lambda r: r["index"])
    else:
        for idx, sample in enumerate(samples, 1):
            rows.append(_run_one(idx, sample))
            if idx % 20 == 0:
                print(f"  [{idx}/{len(samples)}] elapsed={time.time() - t0:.1f}s")

    overall = compute_metrics(rows)
    has_sink = compute_metrics([r for r in rows if r.get("sink") != "none"])
    no_sink = compute_metrics([r for r in rows if r.get("sink") == "none"])

    summary = {
        "dataset": args.dataset,
        "preset": args.preset,
        "model": client.model,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "elapsed_s": round(time.time() - t0, 2),
        "usage": client.get_usage_snapshot(),
        "overall": overall,
        "has_sink": has_sink,
        "no_sink": no_sink,
    }

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M")
    stem = f"eval_{args.dataset}_{args.preset}_{len(samples)}_{ts}"

    csv_path = out_dir / f"{stem}.csv"
    fieldnames = [
        "index", "label", "cwe", "sink", "risk", "verdict", "method",
        "confidence", "calls", "time_s", "window", "a3_ran",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    json_path = out_dir / f"{stem}_summary.json"
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"Saved CSV: {csv_path}\nSaved Summary: {json_path}")


if __name__ == "__main__":
    main()
