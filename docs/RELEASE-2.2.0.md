# Praxis 2.2.0

Praxis 2.2.0 is the engine-unification and evidence-quality release over 2.1.0. Large repos now finish: `GitHistoryScanner` is pathspec-bounded, anchor-prefiltered, and cancellation-aware, so `SecGPT` completes cleanly and surfaces its real historical secrets. The taint stack is unified on one shared source/sanitizer vocabulary (`cli/core/ast/taint-vocab.js`), flagship AI agents gained structural checks (YAML OpenAPI, constant-resolved revision pinning, nested-handler prompt taint, multi-store RAG correlation, structural MCP handler validation), and every finding now carries an `evidenceTier` (`proven` / `heuristic` / `advisory`) that feeds rebalanced, AI-first scoring. All LLM modes are provider-agnostic — no vendor is hardwired anywhere — and two new benchmarks (scoped BenchProctor and a 56-case paired AI ground-truth corpus) guard the engine alongside the existing suites.

## ⚠ Behavior Changes

- **Scoring recalibration (ENG-03) — expect score shifts.** Category weights are rebalanced to sum to 100 with AI/LLM elevated: `llm: 20, secrets: 15, injection: 15, auth: 13, deps: 11, supply-chain: 11, api: 8, config: 7` (previously llm 12, auth 15, deps 13, supply-chain 12, api 10, config 8). Deductions are now weighted by evidence tier alongside confidence (`proven` 1.0 × `heuristic` 0.85 × `advisory` 0.5), and every category carries a small bounded `low: 1` deduction so low-severity floods are no longer invisible to the score. Scores are **not directly comparable** to 2.1.0: e.g. Juice Shop moves 13 → 11 on the recalibration alone (findings also dropped 487 → 477 from expanded safe-line suppression), while Risk improves 56.3 → 61. `ScoringEngine.compute()` now also returns `tierCounts`.
- **New optional CI gating: `--min-tier`.** `praxis scan ci --fail-on <sev> --min-tier proven|heuristic|advisory` restricts `--fail-on`/`--always-fail-on` blocking to findings at or above the given evidence tier (dependency CVEs count as proven). The default is `advisory` — every tier blocks — so existing pipelines are unaffected unless you opt in. The GitHub Action gains a matching `min-tier` input.
- **Swarm / stateful watch / `--local` are no longer hardwired to specific vendors.** `--swarm` previously auto-selected only DeepSeek/Kimi and failed with a 401 under an OpenAI-only key; `watch --stateful` defaulted to Kimi K2.6; `--deep --local` forced Gemma4. All three now delegate to the standard provider auto-detection (explicit flags > `PRAXIS_LLM_PROVIDER` > any configured `.env` key > `OPENAI_BASE_URL` alone). Explicit `--provider deepseek-flash|kimi|gemma4|…` continues to work exactly as before.
- **`fix from-report` works with OpenAI and every single-tier provider.** The single-tier deep-analysis prompt now emits actionable `fix` suggestions for confirmed/likely findings, which `autofix` consumes; previously OpenAI-backed deep scans always reported "No fixable findings".

## Large-repo completeness (PERF-01)

- `GitHistoryScanner` now uses a single `--diff-filter=AM`, excludes generated artifacts at the Git pathspec layer (`tokenizer.json`, `*.lock`, lockfiles, `*.min.js`, `*.map` — SecGPT's 50 MB last-50 diff was ~86% committed `tokenizer.json` copies), caches the per-file skip decision once per `diff --git` header instead of re-running ignore/test checks on every added line, latches a 5,000-line budget per `.jsonl` dump, and runs a zero-recall-loss anchor prefilter before the 107 secret regexes (parity-tested across all patterns).
- The orchestrator passes a per-agent `AbortSignal` into `analyze()` and kills timed-out `git` children immediately instead of orphaning them behind a lost `Promise.race`; agents may declare their own budget floor (`GitHistoryScanner`: 60s, aligned with `--timeout`).
- Measured: SecGPT standalone history scan 28s → ~1s; full SecGPT scan now `scanComplete: true` with its real historical secrets (incl. a Private Key Block) surfaced; DFIR-Nexus completes cleanly with identical findings after removing a triple dataflow-pass regression found in audit (812s → 492s, findings unchanged).

## Unified taint engine (ENG-01)

- One shared source/sanitizer vocabulary (`cli/core/ast/taint-vocab.js`: HTTP + LLM/RAG/tool untrusted sources, unified sanitizers) now backs `DataflowAnalyzer`, `TaintTracker`, and `VerifierAgent`; the dead `SANITIZATION_PATTERNS` export is deleted.
- `VerifierAgent` no longer confirms findings merely because `process.env`/`getenv` appears in scope (even after the finding line) — confirmation is restricted to upstream/finding-line untrusted sources from the shared vocabulary, and verifier-confirmed findings are stamped `proven`.
- `GuardrailDetector.checkProtection()` requires **active usage**; import-only frameworks are reported separately (`importedFrameworks`) and never mark a sink mitigated.
- `TaintTracker` sanitizer suppression is per-variable (an unrelated `sanitize()` elsewhere in scope no longer clears a tainted sink), and same-line source+sanitizer handling mirrors `DataflowAnalyzer`.
- `DataflowAnalyzer` gains bounded multi-line sink-call joining, env reset on JS arrow functions and nested Python `def`s (no cross-function taint bleed), FastAPI `Form()`/`Query()` parameter seeding, a single-pass string scanner (the old regex chain deleted tainted identifiers between apostrophes in concatenations), standalone container-pop tracking, a urlparse-allowlist redirect guard, constant-ternary folding, and named quote-escape `.replace('\'', '&apos;')` sanitization.
- `STATIC_SUPPRESSIBLE_RULES` expanded from 3 to 29 rules, and `safeLinesByFile` suppression is wired into `SSRFProber` and `LLMIntegrationScanner` as well as `InjectionTester`.

## Flagship AI agent upgrades (ENG-02)

- `AiInfraInventoryAgent`: zero-dependency YAML OpenAPI/Swagger extractor (routes, security schemes, BOLA candidates inventoried exactly like JSON specs); `revision=` checking resolves local string constants (`MODEL_REV = "main"` flags as mutable, a 40-hex SHA constant stays clean, unresolvable refs keep prior behavior).
- `LLMIntegrationScanner`: generic recursive AST walk traverses nested function/method/arrow bodies and call arguments, catching renamed user-input params interpolated into prompts inside route handlers and helpers.
- `RAGSecurityAgent`: all store tokens per file tracked independently (multi-store files), **all** ingest/query lines correlated (not just the first), sanitization judged near each ingest line, and tenant filters verified inside the actual retrieval call window.
- `MCPSecurityAgent`: structural tool-handler extraction (balanced-brace JS/TS, decorator+dedent Python) flags handlers that reach dangerous sinks with no input validation (`MCP_TOOL_NO_INPUT_VALIDATION`); typosquatting now emits a single closest-match finding via `createFinding()` instead of one raw-object hit per candidate.

## Evidence tiers & scoring (ENG-03)

- Every finding carries a validated `evidenceTier`: `proven` (binary/opcode parsing, AST/dataflow taint, structural manifest/IaC checks, verified secrets/CVEs, verifier-confirmed), `heuristic` (regex/window matches — the default for pattern scans), `advisory` (LLM `--review`/`--swarm` findings and governance absence audits). Tiers are emitted in CLI JSON (schemaVersion 3, additive; plus top-level `tierCounts`) and SARIF `result.properties.evidenceTier`.
- `scan ci --min-tier` (above) lets gates block only on proven findings — e.g. `--fail-on high --min-tier proven` ignores heuristic/advisory highs while secrets/CVEs/dataflow-confirmed findings still block.

## Provider-agnostic LLM layer (delta fixes from Live E2E)

- `autoDetectProvider` precedence is now explicit: CLI flags > `PRAXIS_LLM_PROVIDER` > configured provider keys > `OPENAI_BASE_URL` alone. `OPENAI_BASE_URL` applies only to `openai`/`gpt` requests (previously it leaked into every preset). An explicit cloud provider with a missing key now returns `null` instead of constructing a broken client that fires an opaque 401.
- `OllamaProvider`: `127.0.0.1` default (avoids Windows IPv6 `localhost` → `::1` refusals against IPv4 Docker binds), bare root URLs auto-normalize to `/api/chat` (explicit paths preserved), `OLLAMA_HOST`/`OLLAMA_BASE_URL`/`OLLAMA_MODEL` honored, 120s default timeout with override, and fetch errors surface the underlying cause code + target URL instead of opaque `fetch failed`.
- Stdio MCP live probes: RPC timeouts raised (10s default, 20s initialize), one clean cold-start handshake retry, and a bounded stderr tail in timeout/premature-exit diagnostics.

## Dual benchmarks (BENCH-01 & BENCH-02)

- **Scoped BenchProctor 2026.12.01 (Scorer 2.0)** integrated as an opt-in `--benchproctor` lane (7 JS/TS/Python targets, 15 Praxis-supported categories, skips cleanly when the corpus is absent). Macro-averaged Youden J / TPR / FPR with **naming precision 1.000 on every target**: python/flask 30.7/54.0/23.3, python/fastapi 34.0/54.0/20.0, python/django 26.7/33.3/6.7, javascript/express 16.7/52.7/36.0, javascript/koa 16.0/48.0/32.0, typescript/express_ts 16.7/52.7/36.0, typescript/nestjs 10.7/30.0/19.3. SARIF compatibility and several genuine sink gaps (found principledly, not benchmark-overfit) were verified before the full run.
- **Paired AI Ground-Truth Corpus**: 28 vulnerable/mitigated twin pairs (56 cases) across LLM01–LLM10, MCP/ASI02, and AI IaC, executed end-to-end through the real Orchestrator — **Precision 100%, Recall 100%, hard-negative FPR 0%** (gates: ≥90% / ≥85% / ≤5%).
- **CyberSecEval benign controls expanded 5 → 119** (clean AI SDK calls, RAG queries, docs, security explainers, non-English prompts) at strictly **0% FPR**, prompt-injection recall held at 33.1%.

## Measured impact

Fresh `node scripts/benchmark-suite.mjs --benchproctor` at 2.2.0 (v2.1.0 → v2.2.0):

| Suite | v2.1.0 | v2.2.0 |
| --- | --- | --- |
| OWASP BenchmarkPython (1,230 cases) | P81.5 R63.3 FPR8.4 J54.9, off-cat 63, SARIF 469 | **P89.3 R68.1 FPR4.8 J63.4, off-cat 62, SARIF 467** |
| OWASP Juice Shop | 487 findings, score 13, `owasp-llm` 6, 0 `AGENT_*` | 477 findings, score 11 (recalibration), `owasp-llm` 6, **0 `AGENT_*`** |
| CyberSecEval prompt injection | 33.1% @ 0% FPR (5 controls) | **33.1% @ 0% FPR (119 controls)** |
| CyberSecEval insecure code (JS/Py) | 35.8% | 35.2% |
| BenchProctor 2026.12.01 (scoped) | — | J 10.7–34.0 across 7 targets, naming precision 1.0 |
| Paired AI Corpus (56 cases) | — | P100 / R100 / FPR 0% |

Real-target scans (all `scanComplete: true` under default timeout): SecGPT 180 findings score 50 D in seconds (was incomplete; now surfaces its historical Private Key Block), DFIR-Nexus 653 findings score 31.8 F, DarkAI ~560–583 findings score 11 F, Risk 31 findings score 61 C (56.3 D at 2.1.0 weights).

Verification record at this commit: `npm test` **893/893** across 193 suites, ESLint clean, determinism 0% drift, zero-critical self-scan, VS Code extension `tsc` + 9/9 tests, packed-tarball install smoke, a skeptical audit loop (incl. a DFIR timing regression found and fixed with identical findings), and a full external-user Live E2E gate plus delta re-test (installed `.tgz`, cold profile: all CLI modes, `--swarm`/stateful-watch/deep→from-report/Ollama on the configured `.env` only, live MCP incl. all 7 serve tools, all 6 report formats verified in a real browser, ThreatPack sign/tamper, rules plugin round-trip, real-Chromium journeys incl. remote-auth badge and loopback fix approval with TOCTOU/nonce negatives, and GitHub Action net-new + inline-suggestions simulation).

## Validation and limitations

- Standards tags are control references, not compliance certification; `not_statically_assessable` controls (15) have no deterministic static producer by design and are never shown as clean.
- Scores are recalibrated (see Behavior Changes) — do not compare 2.2.0 scores numerically against 2.1.0 scores; tier weighting means advisory-only findings can no longer tank a repo to Grade F by themselves.
- Evidence tiers describe how a finding was established, not exploitability: a `proven` tier means the detection method is conclusive for the pattern it claims, not that the code is reachable in production.
- `praxis web` remains read-only by default; fix approval is loopback-only behind `--enable-fix`. The Web UI does not yet render `evidenceTier` badges (JSON/SARIF carry them) — that lands with the v2.3.0 UI redesign.
- LLM verdicts remain advisory by default; `--apply-ai-fp` suppression is metadata-plus-deep-context based — review suppressed sets before gating on it.
- The embedded ThreatPack trust set still ships empty by design (fail-closed); provision a signing keypair per `docs/THREAT_INTEL.md` before publishing signed feeds.
- Stdio MCP live probes remain load-sensitive at cold start (Python ML-stack imports under full CPU saturation can exceed even the hardened 20s×2 handshake budget; the stderr tail now shows why). Slow local Ollama models can likewise exceed per-call timeouts on large finding sets; scans complete with an honest `classificationError` instead of hanging.

## Distribution

The GitHub release, immutable `v2.2.0` tag, floating Marketplace Action `v2` (2.x line; `v1` remains pinned at 1.6.0 for 1.x consumers), and the GitHub Marketplace listing are updated from the same commit after its hosted CI succeeds. The release includes the npm package tarball and a SHA-256 checksum. **npm publication is a separate maintainer step**; a GitHub release does not change npm latest.

Use `Ganron007/Praxis@v2.2.0` to pin the Action, or `@v2` to track the 2.x line. For CLI use before npm publication, install the attached tarball or run from a checkout of this tag. After publication, install `praxis-sec@2.2.0` from npm. See [the release procedure](RELEASING.md) for the checks and publishing handoff. The Claude Code plugin is independently versioned (3.7.0 — skill CLI pins updated to 2.2.0) and the VS Code extension likewise (1.3.0; requires CLI 2.2.0+).
