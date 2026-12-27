# VulnAudit-Agent

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-emerald.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Offline CI](https://github.com/Altriaaaaaa/multi-agent-security-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Altriaaaaaa/multi-agent-security-audit/actions/workflows/ci.yml)

**Tool-Aware Multi-Agent Zero-Shot Code Security Auditor** — combining lightweight AST static signal extraction (`tree-sitter`), dual-path multi-agent LLM reasoning (`Tool-Aware Chain + 6-Category Checklist`), post-processing arbitration, supply-chain SCA (`OSV.dev`), **SARIF 2.1.0** reporting, and a **FastAPI + Single-Page HTML** interactive audit console.

> **Core Principle**: Static analyzers provide **deterministic signals & blind-spot boundaries**, never hard filters; LLM agents perform **semantic verification and blind-spot discovery**.

---

## Architecture (V4 Tool-Aware Chain)

```mermaid
flowchart TD
    A["Source Code (C / C++ / Python)"] --> B["CodeSlicer (tree-sitter AST)<br/>Sink Call Graph + Intra-procedural DataFlow + Sanitization"]
    B --> C["Tool Aggregator<br/>CodeSlicer (built-in) + Optional Semgrep / CodeQL Plugins<br/>Consensus Analysis & Blind-Spot Identification"]
    C -->|"Has Sink"| D["Agent 1 · Tool Integrator<br/>(Reads Tool Reports ONLY, Never Raw Code)<br/>Decides Window Strategy & Blind-Spot Risk"]
    C -->|"No Sink (v1.1 A1-Bypass · 0 LLM call)"| E2["Agent 2 · 6-Category Checklist Audit<br/>MEMORY · INTEGER · BOUNDARY · CONCURRENCY · ERROR · LOGIC"]
    D -->|"Sink Detected (iris / medium)"| E1["Agent 2 · Focused Verifier (confirm_it)<br/>Verify Reachability & Sanitizer Bypassability"]
    E1 -->|"v4 Deep Audit (A2=safe/uncertain)"| F["Agent 3 · Blind-Spot Safety Net<br/>Full-Function 6-Category Checklist (Find-Only)"]
    E1 -->|"v4 confirmed_vuln or v4_ci Gate Mode"| G
    E2 --> G["Post-Processing Chain<br/>ConflictArbitrator (1 call on conflict) → ConfidenceCalibrator → OutputQualityChecker"]
    F --> G
    G --> H["Outputs: Rich CLI · JSON · Markdown · SARIF 2.1.0 · FastAPI Web UI"]
```

### Why Dual-Path + 6-Category Checklist?

1. **Sink-Present Path (`confirm_it`)**: When AST/SAST flags a sink (`strcpy`, `memcpy`, `os.system`, `pickle.loads`, etc.), Agent 2 performs focused exploitability verification under a security-first framing (sanitizers must prove completeness; `sizeof(ptr)` on variable-length data is not a guard).
2. **No-Sink Path (6-Category Checklist)**: In real-world C/C++ vulnerability datasets such as PrimeVul, **>90% of vulnerable functions contain no standard libc sink** (UAF, off-by-one, integer overflow, race conditions, missing NULL checks). Replacing open-ended "find any bug" prompts with a structured 6-category fill-in-the-blank checklist (`MEMORY`, `INTEGER`, `BOUNDARY`, `CONCURRENCY`, `ERROR PATHS`, `LOGIC`) lifted no-sink F1 from **0.624 → 0.748** on PrimeVul 200.
3. **Blind-Spot Safety Net (`Agent 3`)**: Even when a flagged sink is genuinely safe (e.g., `memcpy(&dst, &src, sizeof(Struct))`), Agent 3 scans the remainder of the function independently and triggers `ConflictArbitrator` if it discovers an unrelated defect (such as an unguarded `malloc` / NULL dereference).

---

## Quickstart (30 Seconds)

### 1. Install

```bash
git clone https://github.com/Altriaaaaaa/multi-agent-security-audit.git
cd multi-agent-security-audit

# Core CLI + AST scanner + SARIF reporting (zero heavy ML/binary dependencies)
pip install -e .

# With FastAPI Web Demo & dev test suite (recommended)
pip install -e ".[web,dev]"
```

### 2. Configure API Key

```bash
cp .env.example .env
# Fill in DEEPSEEK_API_KEY (or OPENAI_API_KEY / GLM_API_KEY)
# Or run offline Web Demo Mode / local Ollama with zero API keys
```

### 3. Run CLI or Launch Web Demo

```bash
# Check environment & optional plugins
vuln-audit doctor

# Audit a single C or Python file (V4 default)
vuln-audit scan examples/cwe120_01.c

# Audit a directory + OSV.dev SCA dependency check + export SARIF 2.1.0
vuln-audit scan examples/demo_project --sca --format sarif -o reports/audit.sarif.json

# Fast single-call mode (1 LLM call/function) or Low-FPR CI Gate mode (no A3)
vuln-audit scan examples/py_cwe78_01.py --preset v4_ci --format markdown
vuln-audit scan examples/py_cwe78_01.py --preset fast --format markdown

# Launch FastAPI Web Demo + Swagger UI (/docs)
vuln-audit web --port 8000
# Open http://127.0.0.1:8000 (supports built-in Offline Demo Mode without API key!)
```

---

## Benchmark & Ablation Results (Zero-Shot, DeepSeek V4 / V4.1 Flash)

> **Evaluation Scope & Reproducibility Notes**:
> - Default official model ID is **`deepseek-flash`** (`DeepSeek-V4.1-Flash-1214`, `thinking="disabled"` by default; also supports `--model deepseek-v4-pro` and `--thinking enabled|disabled`).
> - The archived course baseline snapshot is permanently tagged at `v0.1-course-baseline`.
> - All 200-sample evaluations below use **1:1 stratified sampling** (100 vulnerable + 100 safe functions) with `CodeSlicer` active (CodeQL/Semgrep plugins are supported by the aggregation protocol and were not required for the zero-build single-function C benchmark).
> - Average cost: **~2.1–2.4 LLM calls/sample** (~458k–588k total tokens / 94–103s with 10 concurrent workers for 200 samples on `deepseek-flash`).

### Main Benchmark Results (200 Stratified Samples)

| Dataset & Model Snapshot | Overall F1 | Precision | Recall | **FPR** | Accuracy | Has-Sink Subset | No-Sink Subset |
|---|:---:|:---:|:---:|:---:|:---:|---|---|
| **PrimeVul 200 (`v1.0`, `deepseek-flash` Dec'26)** | **0.800** | **0.900** | 0.720 | **0.080** | **82.0%** | n=21, R=0.952, F1=0.976* | n=179, P=0.867, R=0.658, **F1=0.748** |
| PrimeVul 200 (`v0.1` + A3, V4-Flash Jul'26) | 0.784 | 0.788 | 0.780 | 0.210 | 78.5% | n=19, R=0.947, F1=0.973* | n=181, P=0.741, R=0.741, F1=0.741 |
| PrimeVul 200 (`v0.1`, V4-Flash Jul'26) | 0.765 | 0.781 | 0.750 | 0.210 | 77.0% | n=19, R=0.789, F1=0.882* | n=181, P=0.741, R=0.741, F1=0.741 |
| PrimeVul 200 (`v0.1`, Pre-Checklist) | 0.674 | 0.787 | 0.590 | 0.160 | 71.5% | n=19, R=0.789, F1=0.882* | n=181, P=0.733, R=0.543, F1=0.624 |
| **BigVul Clean 200 (`v1.0`, `deepseek-flash` Dec'26)** | **0.720** | **0.720** | 0.720 | **0.280** | **72.0%** | n=46, P=0.694, R=0.926, **F1=0.794** | n=154, P=0.734, R=0.644, **F1=0.686** |
| BigVul Clean 200 (`v0.1`, V4-Flash Jul'26) | 0.673 | 0.617 | 0.740 | 0.460 | 64.0% | n=45, P=0.657, R=0.885, F1=0.754 | n=155, P=0.600, R=0.689, F1=0.642 |

> **v1.0 Audited Benchmarks & Engineering Gains (`V4-Flash Jul'26 → V4.1-Flash Dec'26 + v1.0 Fixes`)**: Full per-sample logs are tracked in [`eval_primevul_v4_200_2026-12-27_20-29.csv`](benchmarks/results/eval_primevul_v4_200_2026-12-27_20-29.csv) and [`eval_bigvul_v4_200_2026-12-27_20-30.csv`](benchmarks/results/eval_bigvul_v4_200_2026-12-27_20-30.csv):
> - **PrimeVul 200**: Reached **F1=0.800, Precision=90.0%, Accuracy=82.0%** while cutting **FPR by 2.6× (`0.210 → 0.080`, only 8 FP / 100 safe)** in **93.7s** (~588k total tokens).
> - **BigVul Clean 200**: Lifted **F1 from `0.673 → 0.720` (+4.7pp)**, **Precision +10.3pp (`0.617 → 0.720`)**, **Accuracy +8.0pp (`64.0% → 72.0%`)**, and cut **FPR by -18pp (`0.460 → 0.280`)** in **103.0s** (~458k total tokens, **15.7× faster** than v0.1).
> - **Key v1.0 Pipeline Bug Fixes Validated by Error Analysis**: (1) Added AST coverage-guard & C control-keyword filtering to stop GNU-style/C++ functions from truncating into 153-char `else if` fragments (fixed 12 PrimeVul & 4 BigVul silent truncations); (2) Reordered JSON schema (`reasoning` before `line_numbers`, capped at ≤2 key lines) to eliminate LLM integer-enumeration loops (`[40, 41, ..., 541]`), cutting completion tokens by **>40%**; (3) Tightened C `size_guard` regex so generic `if (ret == 0)` checks no longer downgrade real sinks; (4) Prevented `ConfidenceCalibrator` from reverting explicit `ConflictArbitrator` decisions.

\* *Statistical caveat*: In this 200-sample PrimeVul split, all functions matching a static sink (`n=21` in v1.0 after fixing AST truncation; `n=19` in v0.1) happen to be ground-truth vulnerable (`FP=0, TN=0`), making `Precision=1.00` a property of the subset distribution; that subset primarily measures sink-path **Recall** (`78.9% → 95.2%`).  
*Reference context (different sample distributions)*: Literature zero-shot/fine-tuned baselines on PrimeVul include StarCoder2 7B (F1=0.03), fine-tuned CodeBERT (F1=0.21), and CPG-assisted LLMxCPG (F1=0.62–0.68). Because published full-dataset runs evaluate extreme natural imbalance (~2.7% positive), stratified F1 should be interpreted alongside FPR rather than as a 1:1 leaderboard rank.

### Controlled Ablation Results

#### A. Audited v1.0 Controlled Ablation (BigVul Clean, n=32 Balanced 4-Bucket, Raw Logs Saved)

Executed on the refactored `v1.0` codebase (`deepseek-flash` / `DeepSeek-V4.1-Flash-1214`, 8 samples per bucket: `vuln+sink`, `safe+sink`, `vuln+no_sink`, `safe+no_sink`). Full logs are tracked in [`benchmarks/results/ablation_bigvul_32_2026-12-27_15-27_details.csv`](benchmarks/results/ablation_bigvul_32_2026-12-27_15-27_details.csv), [`thinking_fast_bigvul32.json`](benchmarks/results/thinking_fast_bigvul32.json), and [`thinking_v4_bigvul32.json`](benchmarks/results/thinking_v4_bigvul32.json):

| Configuration (`deepseek-flash`) | Thinking | n | F1 | Precision | Recall | FPR | Calls | Key Takeaway |
|---|---:|---:|:---:|:---:|:---:|:---:|---:|---|
| `v3_static_hard_filter` | Off | 32 | 0.118 | 1.000 | 0.063 | 0.000 | 6 | Static hard-filtering misses 15/16 vulns |
| `fast` (`baseline_single_pass`) | **On** | 32 | 0.615 | 0.800 | 0.500 | 0.125 | 32 | 73k tokens; internal CoT lowers F1 vs non-thinking |
| `v4_agent2_flag_it` | Off | 32 | 0.667 | 0.818 | 0.563 | 0.125 | 89 | Conservative A2 framing under-recalls vs `confirm_it` |
| `v4_tool_aware_chain` | **On** | 32 | 0.686 | 0.632 | 0.750 | 0.438 | 81 | 242k tokens (~2.5× cost); over-thinking spikes FPR |
| `fast` (`baseline_single_pass`) | Off | 32 | 0.720 | **1.000** | 0.563 | **0.000** | 32 | Strong low-cost / zero-FP single-call baseline |
| `v4_multi_temp_voting` | Off | 32 | 0.759 | 0.846 | 0.688 | 0.125 | 123 | +38% LLM calls vs V4 with lower F1 |
| **`v4_tool_aware_chain` (default)** | **Off** | **32** | **0.774** | **0.800** | **0.750** | **0.188** | **89** | **Best F1 & Recall; explicit Checklist beats hidden CoT** |

#### A2. Post-Fix `v1.1` Extended Ablations: A1-Bypass, Agent 3 Isolation, 3-Way Code RAG & Model Scaling (BigVul 32 Balanced)

All logs tracked in [`ablation_v11_bigvul32_2026-12-27_summary.json`](benchmarks/results/ablation_v11_bigvul32_2026-12-27_summary.json), [`rag_3way_bigvul32_2026-12-27_summary.json`](benchmarks/results/rag_3way_bigvul32_2026-12-27_summary.json), and [`eval_d2a_32_2026-12-27_summary.json`](benchmarks/results/eval_d2a_32_2026-12-27_summary.json). For the 3-way RAG test, a leak-free KB of **3,202** `(vuln, patch, diff)` pairs was built strictly from official `primevul_train_paired.jsonl` after purging 56 cross-dataset overlaps (`hash` + token Jaccard ≥ 0.75), gated at TF-IDF code cosine `≥ 0.18`:

| Configuration | Model | n | F1 | Precision | Recall | **FPR** | Calls | Time | Key Takeaway |
|---|---|:---:|:---:|:---:|:---:|:---:|---:|---:|---|
| **`v4_a1_bypass` (`v1.1` default)** | `deepseek-flash` | 32 | **0.833** | 0.750 | **0.938** | 0.313 | **76** | **19.7s** | **Deterministic A1-Bypass on no-sink saves 19%–42% calls with zero loss** |
| `v4_no_rag` (baseline) | `deepseek-flash` | 32 | 0.765 | 0.722 | 0.813 | 0.313 | 94 | 22.2s | Post-fix V4 without A1-Bypass |
| `v4_ci` (`agent3=False`) | `deepseek-flash` | 32 | 0.692 | **0.900** | 0.563 | **0.063** | **64** | **16.1s** | **Ultra-low FPR CI gate lever** (A3 adds +25pp Recall, +7.2pp F1) |
| `v4 + diff_rag` (Code Diff RAG) | `deepseek-flash` | 32 | 0.706 | 0.667 | 0.750 | 0.375 | 91 | 20.6s | **-5.9pp vs No-RAG**: high lexical similarity anchors wrong bug pattern |
| `v4 + vulnrag_card` (Root-Cause Cards) | `deepseek-flash` | 32 | 0.688 | 0.688 | 0.688 | 0.313 | 90 | 21.5s | **-7.7pp vs No-RAG**: halves high-sim FPR (`0.143`) but kills Recall (`0.25`) |
| `v4_pro` (`deepseek-v4-pro`) | `deepseek-v4-pro` | 32 | 0.714 | 0.577 | 0.938 | 0.688 | 110 | 66.4s | **3.4× slower**, ignores raw-JSON format, over-flags safe code |
| *Cross-Dataset Boundary: D2A 32* | `deepseek-flash` | 32 | 0.585 | 0.480 | 0.750 | 0.813 | 84 *(62 w/ bypass)* | 23.2s *(17.9s)* | D2A negatives are Infer FP traces requiring inter-procedural caller context |

#### B. Historical `v0.1-course-baseline` PrimeVul Ablation Summary (Console Runs)

1. **Sink-Heavy 30-Sample Ablation** (15 vuln + 15 safe):
   - V3 Static Hard Filter + Truncation: `F1=0.18` (P=0.29, R=0.13)
   - Fair Single-Pass (full code + `confirm_it`): `F1=0.67` (P=0.57, R=0.80)
   - V4 without RAG: `F1=0.70` (P=0.54, R=1.00)
   - V4 with RAG (NVD+KEV 59k docs, `bge-m3`): `F1=0.70` (P=0.54, R=1.00) — **zero F1 delta**
2. **Stratified 4-Bucket Controlled Ablation** (n=28 balanced across sink/no-sink × vuln/safe):
   - Single-Pass + Static Hard Filter (`no_sink=safe`): `F1=0.13` (P=1.00, R=0.07, 1 LLM call)
   - Fair Single-Pass Baseline (full code): `F1=0.40` (P=0.67, R=0.29, 28 calls)
   - V4 Tool-Aware Chain / V4 no RAG / V4 Multi-Temp Voting: `F1=0.62` (multi-temp +33% calls, 0 gain)

### Key Negative Research Takeaways
- **Static Hard-Filtering Destroys Recall**: Short-circuiting `no_sink → safe` collapsed Recall to `6.3%` (BigVul 32) and `7.0%` (PrimeVul 28) because most logic/memory bugs lack classic sinks.
- **Hidden CoT Over-Thinking vs. Explicit Checklist Scaffolding**: Enabling native Thinking Mode on `deepseek-flash` consumed **~2.5× more tokens (`242k` vs `~95k`)** and inflated BigVul 32 FPR from **`0.188 → 0.438`** with identical Recall (`0.750`), confirming that explicit structured checklist scaffolding outperforms unconstrained hidden CoT on safe-code discrimination (hence `thinking="disabled"` is the default).
- **Three-Generation RAG Negative Evidence (Lexical ≠ Structural Isomorphism)**: Beyond NVD prose metadata RAG (`0` gain), even leak-free **Code-to-Code Patch Diff RAG (`-5.9pp`, F1=0.706)** and **Distilled VulnRAG Root-Cause Cards (`-7.7pp`, F1=0.688)** underperformed pure V4 Checklist on cross-repository C/C++ auditing due to **anchoring bias** (high lexical similarity up to `0.49` still matches same-library *different-bug* patches). RAG remains **disabled by default** (`pip install -e ".[rag]"`), reserved for proprietary/internal API rulebases or PDG-clone variant analysis.
- **Model Scaling & Instruction Adherence (`deepseek-v4-pro` vs `deepseek-flash`)**: Larger `deepseek-v4-pro` ran **3.4× slower** (`66.4s` vs `19.7s`), repeatedly emitted prose CoT before JSON (causing parse fallbacks), and doubled FPR (`0.688` vs `0.313`), confirming `deepseek-flash` (`thinking="disabled"`) as the optimal structured-agent backbone.
- **Multi-Temperature Voting Adds Cost Without Gain**: Temperature voting (`0.0/0.3/0.7`) increased LLM calls by 33%–38% (`123 vs 89` on BigVul 32) with no F1 improvement over single-pass Agent 2.

Reproduce benchmarks with automatic CSV + JSON logging (see [`docs/reproducibility.md`](docs/reproducibility.md)):
```bash
python benchmarks/run_eval.py --dataset bigvul --preset v4 --limit 200 --workers 6
python benchmarks/run_ablation.py --dataset bigvul --samples 32 --workers 8
```

---

## Project Structure

```text
multi-agent-security-audit/
├── pyproject.toml                   # Package metadata, optional extras [web/rag/dev], CLI entry
├── config.example.yaml              # YAML config template with ${ENV_VAR} expansion
├── src/vuln_audit/
│   ├── config.py / schemas.py       # Pydantic settings & typed AuditReport / FindingResult
│   ├── engine.py                    # High-level AuditEngine facade (snippet / file / directory)
│   ├── cli.py                       # `vuln-audit scan | doctor | web`
│   ├── llm/                         # OpenAI-compatible client (429/5xx backoff), Ollama, JSON parser
│   ├── scanner/                     # tree-sitter CodeSlicer (C/Py), DataFlow, Sanitization, SCA, optional Semgrep/CodeQL
│   ├── pipeline/                    # V4 orchestrator, presets, dynamic windows, prompts, strategies, post-processor
│   ├── rag/                         # Optional lazy-imported ChromaDB extension (off by default)
│   ├── reporting/                   # Rich CLI, JSON, Markdown, SARIF 2.1.0 exporters
│   └── web/                         # FastAPI REST server + single-page HTML console
├── benchmarks/                      # Reproducible evaluation & controlled ablation scripts
├── examples/                        # Curated C & Python vulnerable/safe sample files
├── docs/                            # Design evolution & historical evaluation records
└── tests/                           # 31 offline pytest unit & integration tests (0 API key)
```

---

## Development & Testing

```bash
# Run full offline test suite (AST, JSON parser, V4 E2E mock, retries, SARIF, FastAPI)
pytest tests/ -v
```

## Limitations & Roadmap

- **Intra-Procedural Static Context**: Current `DataFlowAnalyzer` operates within single functions; cross-file/inter-procedural call-graph slicing is a planned enhancement.
- **Code-Specialized RAG**: Replacing text embeddings + CVE summaries with code-specialized embeddings (e.g., UniXcoder/CodeBERT) over paired vulnerable/patched diffs (CVEfixes) remains an open research direction.
- **Project-Level Context**: Integrating repository symbol indexing and Git diff-scoped PR auditing in GitHub Actions.

## License

MIT License — see [LICENSE](LICENSE).
