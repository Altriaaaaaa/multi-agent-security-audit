"""Controlled ablation study runner with exact 4-bucket stratification and automatic CSV/JSON logging.

Fixes legacy `30 // 4 = 7` sample-count mismatch by defaulting to `--samples 32` (8 per bucket:
vuln+sink, safe+sink, vuln+no_sink, safe+no_sink) and persisting every run to reports/.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import json
import re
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

SINK_RE = re.compile(
    r"\b(strcpy|strcat|sprintf|memcpy|memmove|gets|scanf|system|popen|execve"
    r"|printf|fprintf|free|malloc|calloc|realloc|send|recv|read|write|fopen)\s*\("
)


def load_four_bucket_samples(dataset: str, n: int) -> list[dict[str, Any]]:
    per = max(1, n // 4)
    buckets: dict[str, list[dict[str, Any]]] = {"vs": [], "ss": [], "vn": [], "sn": []}

    if dataset == "primevul":
        path = DATA_DIR / "primevul_test.csv"
        if not path.is_file():
            raise FileNotFoundError(f"Missing {path}")
        csv.field_size_limit(min(sys.maxsize, 10**7))
        with path.open(encoding="utf-8", errors="replace") as fh:
            iterator = (
                {"code": r.get("code", ""), "label": "vuln" if int(r.get("target", "0")) == 1 else "safe"}
                for r in csv.DictReader(fh)
            )
            for item in iterator:
                has_sink = bool(SINK_RE.search(item["code"]))
                key = ("v" if item["label"] == "vuln" else "s") + ("s" if has_sink else "n")
                if len(buckets[key]) < per:
                    buckets[key].append(item)
                if all(len(v) >= per for v in buckets.values()):
                    break
    else:
        path = DATA_DIR / "bigvul_clean_200.json"
        for row in json.loads(path.read_text(encoding="utf-8")):
            code = row.get("code", "")
            label = "vuln" if (row.get("label") == "vuln" or row.get("has_vulnerability")) else "safe"
            has_sink = bool(SINK_RE.search(code))
            key = ("v" if label == "vuln" else "s") + ("s" if has_sink else "n")
            if len(buckets[key]) < per:
                buckets[key].append({"code": code, "label": label})
            if all(len(v) >= per for v in buckets.values()):
                break

    return buckets["vs"] + buckets["ss"] + buckets["vn"] + buckets["sn"]


def _eval_one_sample(
    client: Any,
    idx: int,
    sample: dict[str, Any],
    params: dict[str, Any],
    name: str,
) -> dict[str, Any] | None:
    slicer = CodeSlicer()
    slices = slicer.slice_code(sample["code"], "c")
    if not slices or not slices[0].get("code"):
        return None
    res = run_pipeline(slices[0], client, params, use_cache=False)
    return {
        "config": name,
        "index": idx,
        "label": sample["label"],
        "sink": slices[0].get("sink_type") or "none",
        "verdict": res.get("final_verdict", "safe"),
        "method": res.get("final_method", ""),
        "calls": int(res.get("_llm_calls", 0)),
    }


def eval_config(
    client: Any,
    samples: list[dict[str, Any]],
    params: dict[str, Any],
    name: str,
    workers: int = 1,
) -> dict[str, Any]:
    tp = fp = fn = tn = calls = 0
    per_sample: list[dict[str, Any]] = []
    t0 = time.time()

    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(_eval_one_sample, client, idx, sample, params, name)
                for idx, sample in enumerate(samples, 1)
            ]
            for fut in as_completed(futs):
                row = fut.result()
                if row is not None:
                    per_sample.append(row)
        per_sample.sort(key=lambda r: r["index"])
    else:
        for idx, sample in enumerate(samples, 1):
            row = _eval_one_sample(client, idx, sample, params, name)
            if row is not None:
                per_sample.append(row)

    for row in per_sample:
        calls += int(row["calls"])
        gt = row["label"] == "vuln"
        pred = row["verdict"] == "vuln"
        if gt and pred:
            tp += 1
        elif not gt and pred:
            fp += 1
        elif gt and not pred:
            fn += 1
        else:
            tn += 1

    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "config": name,
        "n": tp + fp + fn + tn,
        "precision": round(p, 4),
        "recall": round(r, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "calls": calls,
        "elapsed_s": round(time.time() - t0, 2),
        "rows": per_sample,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run controlled ablation study with full CSV/JSON logging")
    parser.add_argument("--dataset", default="bigvul", choices=["primevul", "bigvul"])
    parser.add_argument("--samples", type=int, default=32, help="Total samples (divisible by 4)")
    parser.add_argument("--include-rag", action="store_true", help="Also run V4 with optional RAG enabled")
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
    samples = load_four_bucket_samples(args.dataset, args.samples)
    print(f"Loaded {len(samples)} balanced 4-bucket samples from {args.dataset}")

    configs: list[tuple[str, dict[str, Any]]] = [
        ("baseline_single_pass_fair", get_params("fast")),
        ("v4_tool_aware_chain", get_params("v4")),
        ("v4_agent2_flag_it", get_params("v4", {"llm": {"agent2_bias": "flag_it"}})),
        (
            "v4_multi_temp_voting",
            get_params("v4", {"llm": {"agent2_temperatures": [0.0, 0.3, 0.7], "voting_threshold": 0.5}}),
        ),
        ("v3_static_hard_filter", get_params("v3")),
    ]
    if args.include_rag:
        configs.insert(2, ("v4_with_rag", get_params("v4_rag")))

    summary_rows: list[dict[str, Any]] = []
    all_sample_rows: list[dict[str, Any]] = []

    for name, params in configs:
        res = eval_config(client, samples, params, name, workers=max(1, args.workers))
        all_sample_rows.extend(res.pop("rows"))
        summary_rows.append(res)
        print(
            f"  {name:<26} n={res['n']} F1={res['f1']:.4f} P={res['precision']:.4f} "
            f"R={res['recall']:.4f} FPR={res['fpr']:.4f} calls={res['calls']}"
        )

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M")
    stem = f"ablation_{args.dataset}_{len(samples)}_{ts}"

    json_path = out_dir / f"{stem}_summary.json"
    json_path.write_text(json.dumps(summary_rows, indent=2, ensure_ascii=False), encoding="utf-8")

    csv_path = out_dir / f"{stem}_details.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["config", "index", "label", "sink", "verdict", "method", "calls"])
        writer.writeheader()
        writer.writerows(all_sample_rows)

    print(f"\nSaved summary: {json_path}\nSaved details: {csv_path}")


if __name__ == "__main__":
    main()
