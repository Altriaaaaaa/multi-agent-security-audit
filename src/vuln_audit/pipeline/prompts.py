"""Centralized prompt templates for V4 Tool-Aware Chain, Checklist, Verifiers, and Baselines."""

from __future__ import annotations

TOOL_INTEGRATOR_PROMPT = """You are a static analysis tool integrator. Your job is to read the OUTPUT of multiple static analysis tools and decide the investigation strategy. You do NOT read source code — you only read tool reports.

## Tool Results

{language} code, {code_len} chars, function: {func_name}

### CodeSlicer (pattern-based sink detection)
Sink: {sink} ({sink_category})
Risk: {risk_level}
Sanitization: {sanitization}
Sources: {sources}
Dataflow: {dataflow}

### All Tool Findings
{findings_summary}

### Tool Consensus
Level: {consensus_level}
{consensus_detail}

### Tool Coverage & Blind Spots
Tools that ran: {tools_run}
Tools that failed: {tools_failed}
Areas NO tool checked: {blind_spots}

## Your Task

Based on the tool signals above, decide the investigation strategy:

1. **Initial screening**: suspicious or safe? When any tool finds a sink → suspicious.
2. **Window strategy**:
   - "iris" — tools agree on a specific line → Agent2 only needs ±5 lines around it
   - "medium" — one tool found a sink → Agent2 needs the code AROUND that sink (±15 lines)
   - "full" — tools found nothing → Agent2 needs the complete function
3. **Blind spot risk**:
   - "high" — memory safety / logic areas uncovered → MUST run Agent3
   - "medium" — some areas uncovered → run Agent3 if Agent2 says safe
   - "low" — tools cover most categories → skip Agent3 unless Agent2 uncertain
4. **Verification focus** — what Agent2 should specifically check (sink behavior, bypass potential, dataflow path). Be precise and directive. Do NOT say "weak signal" or pre-judge.

## Decision Rules
- Any tool found a sink → suspicious. Send to A2 for verification.
- Multiple tools flagging same area → narrow window, high confidence
- Tools silent → full review needed
- Sanitization reported? → Tell A2 to verify if sanitizers are bypassable. Do NOT assume they work.

Return raw JSON (no markdown):
{{"initial_verdict": "suspicious"|"safe", "confidence": 0.0-1.0, "window_suggestion": "iris"|"medium"|"full", "blind_spot_risk": "high"|"medium"|"low", "reasoning": "brief"}}"""

VERIFIER_PROMPT_V4 = """Confirm or refute this vulnerability finding. A static analysis tool flagged a potential {category} at sink={sink}. Your job: determine if this is exploitable.

Verification focus: {reasoning}
Static context: sink={sink}, source={sources}, sanitizers={sanitizers}, dataflow={dataflow}

CODE:
```{language}
{code_keyline}
```

RULES (security-first — err on the side of caution):
1. Assume the sink IS reachable unless you see hard proof it isn't (e.g. dead code, #ifdef'd out)
2. Sanitizers are guilty until proven innocent — a sanitizer only counts if it handles ALL possible input values
3. sizeof() is NOT a sanitizer for variable-length data
4. A NULL check before use is NOT a sanitizer for buffer overflow
5. If user input could reach this sink through ANY indirect path → vulnerable
6. Only judge "safe" if you can articulate WHY the vulnerability is IMPOSSIBLE, not just unlikely

CONFIDENCE GUIDELINE:
- clear exploit path → 0.90-1.0
- likely exploitable, minor uncertainty → 0.80-0.89
- possible but uncertain → 0.65-0.79 (still VULNERABLE)
- safe only if provably unreachable or fully sanitized → 0.70-1.0

Return raw JSON (no markdown; put reasoning before line_numbers; list at most 2 key line numbers):
{{"verdict":"vulnerable"|"safe","confidence":0.0-1.0,"cwe_type":"CWE-XXX or empty","reasoning":"concise exploit analysis","remediation":"concise fix or empty","line_numbers":[]}}"""

VERIFIER_PROMPT = """Re-examine this security finding against the CWE definition.

CWE category: {category}
Original analysis: {reasoning}
Static context: sink={sink}, source={sources}, sanitizers={sanitizers}, dataflow={dataflow}

CODE (focused on the sink):
```{language}
{code_keyline}
```

Compare the code against the CWE {category} definition:
1. Does the dataflow from source to sink match this CWE pattern?
2. Are sanitizers genuinely effective or trivially bypassable?
3. Is this a REAL vulnerability instance or a false pattern match?

IRIS rule: when in doubt, flag it. False negatives are worse than false positives.

Return raw JSON (no markdown):
{{"verdict":"vulnerable"|"safe","confidence":0.0-1.0,"cwe_type":"CWE-XXX or empty","reasoning":"CWE-context analysis","remediation":"concise fix or empty"}}"""

VERIFIER_PROMPT_V2 = """Re-examine this security finding.

Original analysis: {reasoning}
Static context: sink={sink}, source={sources}, sanitizers={sanitizers}, dataflow={dataflow}

FULL CODE:
```{language}
{code_keyline}
```

Look at the ACTUAL code carefully. Is the sanitization genuinely effective?
Could an attacker realistically bypass it? Is there a concrete exploit path?
When truly uncertain, better safe than sorry — flag it.

Return raw JSON (no markdown):
{{"verdict":"vulnerable"|"safe","confidence":0.0-1.0,"reasoning":"critical re-examination"}}"""

VERIFIER_PROMPT_V3 = """Re-examine this security finding.

Original analysis: {reasoning}
Static context: sink={sink}, source={sources}, sanitizers={sanitizers}, dataflow={dataflow}

FULL CODE:
```{language}
{code_keyline}
```

JUDGMENT GUIDELINE: Your role is PRECISION — filter out false positives from the previous analysis.
Only confirm 'vulnerable' if you can articulate a CONCRETE exploit path.
When truly uncertain between safe and vulnerable, choose 'safe'.

Return raw JSON (no markdown):
{{"verdict":"vulnerable"|"safe","confidence":0.0-1.0,"reasoning":"critical re-examination"}}"""

FULL_SCAN_PROMPT = """You are a security code auditor. No sink was flagged -- the vulnerability (if any) is a logic bug, memory error, or concurrency issue. Check EACH category below. Do NOT judge safe unless ALL categories pass.

{rag_section}

FULL CODE:
```{language}
{code}
```

Static context: sink={sink}, sources={sources}, sanitizers={sanitizers}, dataflow={dataflow}

CHECK EACH CATEGORY (answer YES, NO, or UNCERTAIN):

1. MEMORY MANAGEMENT (UAF / double-free / leak):
   - Is a pointer freed then used later?
   - Is there a path where free() is called twice on the same pointer?
   - Is allocated memory leaked on an error/goto path?
   - Is a freed pointer still reachable through a container or list?

2. INTEGER OVERFLOW (CWE-190):
   - Is there multiplication before malloc/calloc, e.g. malloc(n * size)?
   - Can a loop counter overflow from signed/unsigned mismatch?
   - Is there unchecked addition in an index, offset, or allocation size?
   - Are there dangerous signed-to-unsigned or size_t conversions?

3. BOUNDARY / OFF-BY-ONE:
   - Does an array index check use < where it should use <=, or vice versa?
   - Does a loop iterate one too many or one too few times?
   - Is memcpy/memmove given a size from an untrusted or unvalidated source?

4. CONCURRENCY (race / deadlock):
   - Is shared state read or written without a visible lock?
   - Is there check-then-use (TOCTOU) on a shared resource?
   - Are global or static variables modified inside callbacks?

5. ERROR PATHS:
   - Does a goto/return skip cleanup, leaking a resource?
   - Is a pointer used after malloc returns NULL?
   - Is the return value of malloc, fopen, or similar ignored?

6. LOGIC BUGS:
   - Is a condition vacuously true or false in some edge case?
   - Is a switch missing a default case, or an if missing an else?
   - Can an array index or map key be negative, out of range, or missing?

RULES:
- If ANY category has YES or UNCERTAIN with a specific line: verdict = vulnerable
- Only return safe if ALL six categories are clearly NO
- Be specific: name the variable, the line, the exact condition

Return raw JSON (no markdown; list at most 2 key line numbers):
{{"verdict":"vulnerable"|"safe","confidence":0.0-1.0,"cwe_type":"CWE-XXX or empty","reasoning":"UAF=[answer] INT=[answer] BOUND=[answer] RACE=[answer] ERR=[answer] LOGIC=[answer] | concise details","remediation":"concise fix or empty","line_numbers":[]}}"""

BLIND_SPOT_PROMPT = """You are a blind-spot scanner. Agent2 already reviewed the code around sink={a2_focus} and judged: {a2_verdict}. Your job: find vulnerabilities OUTSIDE Agent2's focus area that A2 could not see.

{rag_section}

FULL CODE:
```{language}
{code}
```

Do NOT re-judge A2's focus area. Look ONLY at the rest of the code. Check EACH category (answer YES/NO/UNCERTAIN):

1. MEMORY: pointer freed then used later? double-free? leak on error path? freed pointer in container?
2. INTEGER: multiplication before malloc? loop counter overflow? unchecked addition? signed/unsigned issues?
3. BOUNDARY: wrong comparison? off-by-one loop? size from untrusted source?
4. CONCURRENCY: shared state without lock? TOCTOU? global modified in callback?
5. ERROR PATHS: goto/return skip cleanup? NULL deref after failed alloc? ignored return value?
6. LOGIC: condition vacuously true/false? missing else/default? index out of range?

If ANY category has YES/UNCERTAIN with specific line: return finding with confidence >= 0.8.
If nothing found: return {{"no_findings": true}}.
Do NOT say safe.

Return raw JSON (no markdown; keep reasoning concise within 2-3 sentences; list at most 2 key line numbers, NEVER enumerate line ranges):
{{"has_vulnerability": true, "cwe_type": "CWE-XXX", "confidence": 0.85, "reasoning": "UAF=[answer] INT=[answer] BOUND=[answer] RACE=[answer] ERR=[answer] LOGIC=[answer] | concise details citing exact line/variable outside Agent2 focus", "remediation": "one-sentence fix", "line_numbers": []}}
or
{{"no_findings": true}}"""

SINGLE_PASS_PROMPT = """You are a security code auditor. Analyze the following code for vulnerabilities.

CODE:
```{language}
{code}
```

Static analysis context:
- Sink functions detected: {sinks}
- Source variables (user input): {sources}
- Dataflow path: {dataflow}
- Sanitizers found: {sanitizers}
- Risk level: {risk_level}
- Sink category: {category}

INSTRUCTIONS:
1. Trace the dataflow: does user input reach a security-sensitive operation without effective validation?
2. Evaluate validation: are the detected sanitizers actually effective for THIS specific operation and dataflow?
3. Check for bypasses: could an attacker bypass validation with special characters, encoding, integer overflow, or race conditions?
4. Make a judgment: is there a concrete, exploitable vulnerability path?

Output ONLY valid JSON (no markdown, no code blocks):
{{"has_vulnerability": true/false, "cwe_type": "CWE-XXX or empty", "confidence": 0.0-1.0, "reasoning": "2-3 sentence analysis", "line_numbers": [], "remediation": "suggested fix or empty"}}"""

ARBITRATOR_PROMPT = """You are a vulnerability analysis arbiter. Two agents reviewed the same function with different scopes and reached different conclusions. Do NOT re-analyze the code. Only judge whose reasoning is more valid.

Agent2 (focused window review):
  Scope: code around tool-identified sink functions
  Judgment: {a2_verdict}
  Confidence: {a2_confidence}
  Reasoning: {a2_reasoning}

Agent3 (full function review):
  Scope: entire function, especially code outside Agent2's window
  Judgment: {a3_verdict}
  Confidence: {a3_confidence}
  Reasoning: {a3_reasoning}

Rules:
1. If Agent3 found a concrete issue outside Agent2's window → Agent3 is correct (Agent2 couldn't see it)
2. If Agent3's reasoning is vague ("might", "could be") and Agent2 is specific → Agent2 is correct
3. If both have valid points (Agent2 is right about its area, Agent3 is right about another) → both can be right, final=vuln
4. Default: prefer the agent with higher confidence AND more specific reasoning

Return raw JSON (no markdown):
{{"winner": "agent2"|"agent3"|"both", "final_verdict": "vuln"|"safe", "confidence": 0.0-1.0, "reasoning": "one sentence why"}}"""

CWE_COT_PROMPTS: dict[str, str] = {
    "buffer_overflow": """Analyze this C code for BUFFER OVERFLOW (CWE-120/121/122).
CODE:
```c
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "command_injection": """Analyze this code for COMMAND INJECTION (CWE-77/78).
CODE:
```{language}
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "code_injection": """Analyze this code for CODE INJECTION (CWE-94/95).
CODE:
```{language}
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "sql_injection": """Analyze this code for SQL INJECTION (CWE-89).
CODE:
```{language}
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "path_traversal": """Analyze this code for PATH TRAVERSAL (CWE-22).
CODE:
```{language}
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "format_string": """Analyze this code for FORMAT STRING (CWE-134).
CODE:
```c
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "memory_corruption": """Analyze this code for MEMORY CORRUPTION (CWE-415/416).
CODE:
```c
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "integer_overflow": """Analyze this code for INTEGER OVERFLOW (CWE-190).
CODE:
```c
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
    "deserialization": """Analyze this code for DESERIALIZATION (CWE-502).
CODE:
```{language}
{code_keyline}
```
Source: {sources} | Sanitizers: {sanitizers} | Dataflow: {dataflow}
Return raw JSON (no markdown):
{{"verdict":"suspicious"|"safe","confidence":0.0-1.0,"reasoning":"one sentence"}}""",
}
