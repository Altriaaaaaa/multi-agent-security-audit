# V4 管道评测报告与核心结论（v1.0 更新版）

**最后更新**: 2026-12-27（同步保留 2026-07-20 `v0.1-course-baseline` 历史基线对比）  
**默认模型**: `deepseek-flash`（官方 ID，对应 `DeepSeek-V4.1-Flash-1214`，默认 `thinking="disabled"`）  
**评测管道**: V4 Preset（Tool-Aware Multi-Agent Chain + 6-Category Checklist + ConflictArbitrator）  
**可审计日志**: 全部 `v1.0` 逐样本 CSV 与汇总 JSON 均追踪在 [`benchmarks/results/`](../benchmarks/results/)

---

## 1. 核心评测结果（200 样本 1:1 分层采样）

> **采样说明**：PrimeVul 200 与 BigVul Clean 200 均采用 **100 漏洞 + 100 安全** 1:1 分层抽样；所有样本仅使用内置 `tree-sitter` `CodeSlicer` 提取静态信号（零外部二进制依赖），平均每样本调用 **2.16–2.38 次 LLM**，10 并发下 200 样本总耗时 **93.7s–103.0s**。

### 1.1 v1.0（2026-12-27）vs v0.1 课程基线（2026-07-20）

| 指标 | PrimeVul 200 (`v0.1`) | **PrimeVul 200 (`v1.0`)** | 变化 | BigVul Clean 200 (`v0.1`) | **BigVul Clean 200 (`v1.0`)** | 变化 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Overall F1** | 0.765 *(+A3: 0.784)* | **0.800** | **+3.5pp** *(+1.6pp)* | 0.673 | **0.720** | **+4.7pp** |
| **Precision** | 0.781 *(+A3: 0.788)* | **0.900** | **+11.9pp** | 0.617 | **0.720** | **+10.3pp** |
| **Recall** | 0.750 *(+A3: 0.780)* | **0.720** | -3.0pp | 0.740 | **0.720** | -2.0pp |
| **FPR（越低越好）** | 0.210 | **0.080** | **-13.0pp（降 2.6×）** | 0.460 | **0.280** | **-18.0pp** |
| **Accuracy** | 77.0% *(+A3: 78.5%)* | **82.0%** | **+5.0pp** | 64.0% | **72.0%** | **+8.0pp** |
| **有 Sink 子集** | n=19, F1=0.882* *(+A3: 0.973)* | **n=21, R=0.952, F1=0.976*** | TP 20/21 | n=45, F1=0.754 | **n=46, P=0.694, R=0.926, F1=0.794** | **+4.0pp** |
| **无 Sink 子集** | n=181, F1=0.741 | **n=179, P=0.867, R=0.658, F1=0.748** | **+0.7pp, FPR 降至 0.08** | n=155, F1=0.642 | **n=154, P=0.734, R=0.644, F1=0.686** | **+4.4pp** |
| **LLM 调用数** | 420 (2.10/样本) | **432 (2.16/样本)** | 基本持平 | 447 (2.24/样本) | **475 (2.38/样本)** | +6% |
| **Token 消耗** | — | **588,398** (508k in / 80k out) | 输出大幅压缩 | — | **457,741** (367k in / 90k out) | — |
| **墙钟耗时** | 1,052s（串行） | **93.7s**（10 并发） | **11.2× 加速** | 1,615s（串行） | **103.0s**（10 并发） | **15.7× 加速** |
| **审计日志** | 控制台记录 | [`eval_primevul_v4_200_2026-12-27_20-29.csv`](../benchmarks/results/eval_primevul_v4_200_2026-12-27_20-29.csv) | 100% 落盘 | 控制台记录 | [`eval_bigvul_v4_200_2026-12-27_20-30.csv`](../benchmarks/results/eval_bigvul_v4_2026-12-27_20-30.csv) | 100% 落盘 |

> \* **统计透明说明**：在 PrimeVul 200 分层抽样中，命中静态 sink 的样本（`v1.0` 修复 AST 截断后为 `n=21`，`v0.1` 为 `n=19`）全部属于真漏洞（`FP=0, TN=0`），因此该子集 `Precision=1.00` 由样本分布决定，应重点解读其 **Recall（`95.2%`, 20/21）** 而非精确率。

### 1.2 Agent 3 + ConflictArbitrator 盲区兜底量化验证

从 `v1.0` 逐样本日志直接统计：
- **PrimeVul 200**：Agent 3 共触发 **17** 次；其中 **14** 次在 Agent 2 判定 `false_positive` 后触发 `ConflictArbitrator` 仲裁，**14/14（100%）成功捞回真漏洞（`TP=14, FP=0`）**，将有 sink 子集召回率推高至 **95.2%**。
- **BigVul Clean 200**：Agent 3 共触发 **38** 次；其中 **33** 次进入 `ConflictArbitrator` 仲裁（`16 TP / 4 TN / 2 FN / 11 FP`），成功捞回 16 个真漏洞并保住 4 个安全函数；剩余 11 个 FP 主要源自 BigVul 存在已修复 sink 或标签噪声的函数。

---

## 2. 受控消融实验与 Thinking Mode 研究

### 2.1 BigVul 32 样本四桶均衡消融（`v1.0`, `deepseek-flash`, 原始日志已归档）

每桶精确 8 样本（`vuln+sink` / `safe+sink` / `vuln+no_sink` / `safe+no_sink`），日志见 [`ablation_bigvul_32_2026-12-27_15-27_details.csv`](../benchmarks/results/ablation_bigvul_32_2026-12-27_15-27_details.csv)、[`thinking_fast_bigvul32.json`](../benchmarks/results/thinking_fast_bigvul32.json) 与 [`thinking_v4_bigvul32.json`](../benchmarks/results/thinking_v4_bigvul32.json)：

| 配置（`deepseek-flash`） | Thinking | n | F1 | Precision | Recall | FPR | Calls | 核心结论 |
|---|---:|---:|:---:|:---:|:---:|:---:|---:|---|
| `v3_static_hard_filter` | Off | 32 | 0.118 | 1.000 | 0.063 | 0.000 | 6 | 静态硬过滤漏掉 15/16 漏洞，召回崩塌 |
| `fast`（单次调用） | **On** | 32 | 0.615 | 0.800 | 0.500 | 0.125 | 32 | 73k tokens；隐式思考反降 F1 并增加误报 |
| `v4_agent2_flag_it` | Off | 32 | 0.667 | 0.818 | 0.563 | 0.125 | 89 | 保守措辞导致 A2 召回不足 |
| `v4_tool_aware_chain` | **On** | 32 | 0.686 | 0.632 | 0.750 | 0.438 | 81 | **242k tokens（~2.5× 成本），过度推理使 FPR 暴涨** |
| `fast`（单次调用） | Off | 32 | 0.720 | **1.000** | 0.563 | **0.000** | 32 | 极低成本、零误报基线 |
| `v4_multi_temp_voting` | Off | 32 | 0.759 | 0.846 | 0.688 | 0.125 | 123 | 调用量 +38%，F1 反低于默认 V4 |
| **`v4_tool_aware_chain`（默认）** | **Off** | **32** | **0.774** | **0.800** | **0.750** | **0.188** | **89** | **综合 F1 与召回最优；显式清单脚手架胜过隐式长思考** |

### 2.2 历史 `v0.1` PrimeVul 消融汇总（保留对照）

- **30 样本（有 sink 偏重）**：V3 静态硬过滤 `F1=0.18` → Fair 单次完整代码 `F1=0.67` → V4 无 RAG `F1=0.70 (R=1.00)` → V4 + RAG（NVD+KEV 5.9 万文档，`bge-m3`）`F1=0.70`（**RAG 零增益**）。
- **28 样本四桶均衡**：静态硬过滤 `F1=0.13` → Fair 单次 `F1=0.40` → V4 / V4 无 RAG / 多温度投票 `F1=0.62`（多温度 +33% 调用无收益）。

### 2.3 `v1.1` 扩展受控消融（A1-Bypass、A3 因果隔离、三代 RAG 对照、模型缩放与 D2A 泛化边界）

全部实验均基于修复后代码在 `BigVul Clean 32` 四桶均衡集与 `D2A 32` 上执行，日志归档于 [`ablation_v11_bigvul32_2026-12-27_summary.json`](../benchmarks/results/ablation_v11_bigvul32_2026-12-27_summary.json)、[`rag_3way_bigvul32_2026-12-27_summary.json`](../benchmarks/results/rag_3way_bigvul32_2026-12-27_summary.json) 与 [`eval_d2a_32_2026-12-27_summary.json`](../benchmarks/results/eval_d2a_32_2026-12-27_summary.json)：

- **三代 RAG 严格零泄露对比**：仅从官方时间切分训练集 `primevul_train_paired.jsonl` 建库，先按代码哈希 + token Jaccard ≥ 0.75 自动剔除 56 对跨库重合样本，得到 **3,202 对纯净训练对**，经源码 TF-IDF 余弦门控（`sim ≥ 0.18`，24/32 命中，8/32 旁路一致 `F1=1.000`）：

| 配置（BigVul 32 均衡） | 模型 | **F1** | Precision | Recall | **FPR** | Calls | 耗时 | 核心结论 |
|---|---|:---:|:---:|:---:|:---:|---:|---:|---|
| **`v4_a1_bypass`（`v1.1` 默认）** | `deepseek-flash` | **0.833** | 0.750 | **0.938** | 0.313 | **76** | **19.7s** | 无 sink 跳过 A1 零掉点，直接省 **19%–42%** 调用 |
| `v4_no_rag`（基线） | `deepseek-flash` | 0.765 | 0.722 | 0.813 | 0.313 | 94 | 22.2s | 修复后标准 V4 基线 |
| `v4_ci`（`agent3=False`） | `deepseek-flash` | 0.692 | **0.900** | 0.563 | **0.063** | **64** | **16.1s** | **低误报 CI 门禁档位**（A3 因果贡献：+25pp R, +7.2pp F1） |
| `v4_flag_it` | `deepseek-flash` | 0.765 | 0.722 | 0.813 | 0.313 | 90 | 21.5s | A3+仲裁兜底修复后，保守 A2 与 `confirm_it` 持平 |
| `v4 + diff_rag`（源码 Diff RAG） | `deepseek-flash` | 0.706 | 0.667 | 0.750 | 0.375 | 91 | 20.6s | **-5.9pp**：高词面相似命中同库不同病，引发误报锚定 |
| `v4 + vulnrag_card`（根因卡片） | `deepseek-flash` | 0.688 | 0.688 | 0.688 | 0.313 | 90 | 21.5s | **-7.7pp**：高相似桶 FPR 压半（`0.143`）但 Recall 暴跌（`0.250`） |
| `v4_pro`（强模型缩放） | `deepseek-v4-pro` | 0.714 | 0.577 | 0.938 | 0.688 | 110 | 66.4s | **慢 3.4×**，违背纯 JSON 指令且对安全代码过度敏感 |
| *D2A 32 跨库泛化* | `deepseek-flash` | 0.585 | 0.480 | 0.750 | 0.813 | 84 *(bypass: 62)* | 23.2s *(17.9s)* | D2A 负样本为 Infer 误报轨迹，暴露单函数过程内上下文上限 |

---

## 3. v1.1 管道配置（最终最优默认版）

```yaml
llm:
  model: "deepseek-flash"        # DeepSeek-V4.1-Flash-1214
  thinking: "disabled"           # 实证显示关闭隐式思考 F1 更高、FPR 更低、Token 省 60%
static_decision:
  no_sink: "uncertain"           # 绝不将无 sink 短路为 safe
  low_risk_sink: "uncertain"
  sanitizer_threshold: 0
  dataflow_required: false
code_window:
  mode: "dynamic"                # 无 sink 直接走完整函数代码
pipeline:
  mode: "tool_aware_chain"
  a1_bypass_no_sink: true        # v1.1 新增：无 sink 确定性直通 A2 Checklist，省 20%-42% 调用
  agent1_temperature: 0.0, max_tokens: 1024
  agent2_temperature: 0.1, max_tokens: 1536
  agent2_bias: "confirm_it"
  agent3_enabled: true           # v4_ci 预设设为 false（Precision=90%, FPR=6.25%）
  agent3_temperature: 0.1, max_tokens: 1536
  arbitrator_max_tokens: 512
  enable_rag: false              # 三代 RAG 实证（文本/Diff/卡片）均为 0 至负收益，默认关闭
post_process:
  enable_conflict_arbitration: true
  enable_confidence_calibration: true
  enable_quality_check: true
```

---

## 4. 关键缺陷排查历程（v0.1 8 项 + v1.0 4 项取证修复）

### 4.1 v0.1 课程阶段 8 项修复（07-20）

| # | 修复 | 效果 |
|---|---|---|
| 1 | AST 调用检测替换子串匹配 | 消除 `SystemInfo* system` 等变量名误报 |
| 2 | `sanitizer_threshold=0` | 18/30 有 sink 样本不再被静态层错误短路 |
| 3 | 完整代码替代 3000 字符截断 | A2 可见函数后半段漏洞与上下文 |
| 4 | A1 措辞从消极改为指令式并去数组 | 消除 A1 JSON 28/30 解析失败与置信度毒化 |
| 5 | `confirm_it` 替代 `flag_it` | 有 sink 召回从 0.07 跃升至 0.87 |
| 6 | JSON 解析器容错（尾部多余引号） | 消除 6/200 解析失败误判 |
| 7 | A2/A3 引入六类结构化 Checklist | 无 sink F1 从 0.624 提升至 0.741 → 0.748 |
| 8 | 消融验证并剥离无效 CVE 元数据 RAG | 去除无收益的外部向量检索依赖与延迟 |

### 4.2 v1.0 上线前全量异常取证 4 项高危修复（12-27）

在 PrimeVul / BigVul 200 样本逐行日志审计中，新发现并根治了 4 个隐蔽工程缺陷（均已补齐回归单测）：

| # | 隐蔽缺陷 | 真实影响 | 根因与修复 |
|---|---|---|---|
| **9** | **AST C 截断误解析** | PrimeVul **12** 个、BigVul **4** 个漏洞函数被静默截断为 ~153 字符的 `else if (...)` 片段（丢弃 98%–99% 代码） | 缺少返回类型的 GNU 风格 C/C++ 函数被 `tree-sitter-c` 将 `else if` 误解析为名为 `"if"` 的 `function_definition`；增加 C 控制关键字过滤 + 50% 字节覆盖率保护回退至 `root`（截断数 `16 → 0`） |
| **10** | **Agent3 `line_numbers` 递增死循环** | `deepseek-flash` 输出 `[40, 41, ..., 541]` 耗尽 `max_tokens`，导致 `reasoning` 字段被截断，`ConflictArbitrator` 拿不到证据（PrimeVul 有 sink F1 一度掉至 `0.500`） | 重排 JSON Schema 使 `reasoning` 位于 `line_numbers` 之前，并限制最多返回 2 个关键行号；输出 Token 锐减 **>40%**，PrimeVul 有 sink F1 从 **`0.500 → 0.976`** |
| **11** | **`size_guard` 正则过宽** | 将普通的 `if (ret == 0)` 误判为缓冲区长度检查，把真实漏洞 sink 降级为 `risk=low` | 移除 `sink_registry.py` 中 `size_guard` 对裸 `\d+` 的宽泛匹配 |
| **12** | **`ConfidenceCalibrator` 推翻仲裁结论** | 当 `ConflictArbitrator` 已明确采纳 Agent 3 判 `vuln` 时，校准器因未匹配硬编码词 `"outside"` 又将其改回 `safe` | `post_processor.py` 中检测到 `_arbitrator_raw` 存在时跳过 A3 降级覆写，尊重仲裁器最终裁决 |

---

## 5. 与学术界基线对比（含分布差异说明）

| 方法 | PrimeVul F1 | 评估条件与备注 |
|---|:---:|---|
| StarCoder2 7B (ICSE '25) | 0.03 | 零样本（自然不平衡全量） |
| CodeBERT 微调 (ICSE '25) | 0.21 | 有监督微调（自然不平衡全量） |
| LLMxCPG (USENIX Security '25) | 0.62–0.68 | 需构建 CPG 图结构输入 |
| V4 (`v0.1`, DeepSeek V4-Flash Jul'26) | 0.765 *(+A3: 0.784)* | 零样本纯代码，200 样本 1:1 分层，FPR=0.210 |
| **VulnAudit-Agent `v1.0` (`deepseek-flash` Dec'26)** | **0.800** | **零样本纯代码，200 样本 1:1 分层，Precision=0.900，FPR=0.080** |

> **方法论严谨性提示**：PrimeVul 真实自然分布极度不平衡（约 2.7% 正样本，36:1），BigVul 亦存在较高标签噪声（ICSE '25 指出约 75%）。因此分层采样下的 F1 不可与全量自然分布榜单做简单 1:1 排位，必须与 **FPR（已从 0.210 降至 0.080）** 联合评估。按自然正样本率 2.7% 推算，`v1.0` 将 FPR 压缩 2.6× 后，在真实仓库中的误报压力将同步下降超过六成。

---

## 6. 总结论（Core Conclusions）

1. **架构结论：静态工具做“信号与盲区边界”，LLM 做“语义验证与结构化排雷”**  
   - 静态分析硬过滤（`no_sink → safe`）会使真实数据集 Recall 崩塌至 **6%–7%**；但将静态信号作为注意力引导、配合 **双路径（有 sink `confirm_it` 验证 + 无 sink 六类 Checklist）+ Agent 3 盲区兜底 + ConflictArbitrator 仲裁**，在零微调、零重型编译依赖下即可达到 **PrimeVul F1=0.800（P=90.0%, FPR=8.0%）** 与 **BigVul F1=0.720**。
2. **模型与推理范式结论：显式结构化脚手架优于黑盒隐式长思考**  
   - 升级至 `DeepSeek-V4.1-Flash`（`deepseek-flash`）并关闭隐式 Thinking Mode 后，精度与低误报能力显著跃升（PrimeVul FPR `0.210 → 0.080`，BigVul FPR `0.460 → 0.280`）；反观开启隐式思考模式，不仅多消耗 **~2.5× Token**，还因对安全代码过度脑补使 FPR 暴涨至 `0.438`。
3. **阴性实验同样构成核心科研结论**  
   - **元数据 RAG 无效**：用通用文本向量检索 NVD/KEV 文字描述与源码漏洞模式存在跨模态鸿沟，对 F1 贡献为 **0**（已诚实默认关闭并隔离至 `.[rag]`）。
   - **多温度投票性价比低**：调用成本增加 **33%–38%**，F1 反低于确定性低温单次验证。
4. **工程取证结论：真实收益往往隐藏在数据链路细节中**  
   - 端到端全量日志审计发现的 4 项工程缺陷（AST 静默截断、JSON 行号枚举死循环、`size_guard` 宽正则、校准器覆写仲裁），合计直接拉升 PrimeVul 有 sink F1 **+47.6pp（0.500 → 0.976）**、压缩输出 Token **>40%**，配合并发执行器实现 **11×–15.7×** 端到端评测提速，使系统真正从“课程实验脚本”跃迁为可复现、可审计、开箱即用的开源安全审计工具（CLI + SARIF 2.1.0 + FastAPI Web Console + 29 项离线 CI 测试）。
