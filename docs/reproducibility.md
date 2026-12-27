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

*(PrimeVul full test split `data/primevul_test.csv` is ~35 MB and excluded from Git; download from the official PrimeVul release and place at `data/primevul_test.csv` to run `--dataset primevul`.)*

### Run 32-Sample Controlled Ablation (Auto-Logs CSV + JSON)

```bash
python benchmarks/run_ablation.py \
  --dataset bigvul \
  --samples 32 \
  --workers 8 \
  --output-dir benchmarks/results
```

Reference audited outputs from 2026-12-27 are tracked directly in `benchmarks/results/`:
- `benchmarks/results/ablation_bigvul_32_2026-12-27_15-27_summary.json`
- `benchmarks/results/ablation_bigvul_32_2026-12-27_15-27_details.csv`

### Run Full 200-Sample Stratified Evaluation

```bash
python benchmarks/run_eval.py --dataset bigvul --preset v4 --limit 200 --workers 6
# With PrimeVul CSV downloaded:
python benchmarks/run_eval.py --dataset primevul --preset v4 --limit 200 --workers 6
```

## 3. Offline CI Verification (Zero API Cost)

```bash
pytest tests/ -v
vuln-audit doctor --skip-network
```
