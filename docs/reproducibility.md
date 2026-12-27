# Reproducibility & Benchmark Guide

This repository preserves both the **frozen course research baseline** and the **refactored v1.0 auditable benchmark suite**.

## 1. Frozen Course Baseline (`v0.1-course-baseline`)

To inspect or reproduce the exact original course-project snapshot (commit `8434461`):

```bash
git checkout v0.1-course-baseline
```

## 2. Reproducing v1.0 Benchmarks & Controlled Ablations

### Prerequisites

```bash
pip install -e ".[web,dev]"
cp .env.example .env
# Set DEEPSEEK_API_KEY (or OPENAI_API_KEY / VULN_AUDIT_API_KEY)
vuln-audit doctor
```

### Included Local Datasets (`data/`)

- `data/bigvul_clean_200.json` — 200 untruncated C functions (100 vulnerable + 100 safe)
- `data/juliet_test_set.json` — 100 Juliet C/C++ synthetic test cases (50/50)
- `data/d2a_test_set.json` — 100 D2A real-project logic/memory samples (50/50)
- `data/test_set.json` — 59 custom C/Python samples (32 vuln / 27 safe)

*(PrimeVul test split `data/primevul_test.csv` is excluded from Git; stream or download `primevul_test.jsonl` from HuggingFace / `hf-mirror.com` and convert to `data/primevul_test.csv` with columns `func,target,cwe` to run `--dataset primevul`.)*

### Run 32-Sample Controlled Ablation & Thinking Mode Study (Auto-Logs CSV + JSON)

```bash
python benchmarks/run_ablation.py \
  --dataset bigvul \
  --samples 32 \
  --workers 8 \
  --output-dir benchmarks/results
```

### Run Full 200-Sample Stratified Evaluation (`deepseek-flash`, Default `thinking=disabled`)

```bash
# BigVul Clean 200 (default model: deepseek-flash, thinking=disabled)
python benchmarks/run_eval.py --dataset bigvul --preset v4 --limit 200 --workers 10

# PrimeVul 200 (with data/primevul_test.csv prepared)
python benchmarks/run_eval.py --dataset primevul --preset v4 --limit 200 --workers 10

# Optional: compare thinking mode or stronger model
python benchmarks/run_eval.py --dataset bigvul --preset v4 --limit 32 --workers 8 --thinking enabled
python benchmarks/run_eval.py --dataset bigvul --preset v4 --limit 32 --workers 8 --model deepseek-v4-pro
```

### Audited Reference Logs Tracked in Git (`benchmarks/results/`)

- **PrimeVul 200 (`v1.0`, `deepseek-flash`, F1=0.800, P=0.900, FPR=0.080)**:
  - `benchmarks/results/eval_primevul_v4_200_2026-12-27_20-29.csv`
  - `benchmarks/results/eval_primevul_v4_200_2026-12-27_20-29_summary.json`
- **BigVul Clean 200 (`v1.0`, `deepseek-flash`, F1=0.720, P=0.720, FPR=0.280)**:
  - `benchmarks/results/eval_bigvul_v4_200_2026-12-27_20-30.csv`
  - `benchmarks/results/eval_bigvul_v4_200_2026-12-27_20-30_summary.json`
- **BigVul 32 Balanced 4-Bucket Controlled Ablation**:
  - `benchmarks/results/ablation_bigvul_32_2026-12-27_15-27_summary.json`
  - `benchmarks/results/ablation_bigvul_32_2026-12-27_15-27_details.csv`
- **Thinking Mode (`enabled` vs `disabled`) Comparison on BigVul 32**:
  - `benchmarks/results/thinking_v4_bigvul32.json`
  - `benchmarks/results/thinking_fast_bigvul32.json`
- **`v1.1` Extended Ablations (A1-Bypass, Agent 3 Isolation / `v4_ci`, `deepseek-v4-pro`, 3-Way Leak-Free Code RAG & D2A 32)**:
  - `benchmarks/results/ablation_v11_bigvul32_2026-12-27_summary.json`
  - `benchmarks/results/ablation_v11_bigvul32_2026-12-27_details.csv`
  - `benchmarks/results/rag_3way_bigvul32_2026-12-27_summary.json`
  - `benchmarks/results/rag_3way_bigvul32_2026-12-27_details.csv`
  - `benchmarks/results/eval_d2a_32_2026-12-27_summary.json`

## 3. Offline CI Verification (Zero API Cost)

```bash
pytest tests/ -v
vuln-audit doctor --skip-network
```
