# Praxis 2.1.0

Praxis 2.1.0 is a methodology and signal-quality release over 2.0.1. It makes standards reporting honest (true 3-state coverage, no false-pass badges), makes LLM verdicts advisory-only by default — matching `scan ci` and the README instead of silently deleting deterministic findings — and purges the largest false-positive floods identified by the post-2.0.1 methodology audit and the external-user simulation gate. Benchmark precision and recall are unchanged; off-category noise drops 78%.

## ⚠ Behavior Changes

**Default LLM false-positive handling changed in `scan full` and `scan ai`.** Previously, a classifier or `--deep` verdict of `FALSE_POSITIVE`/`false_positive`/`skip` **removed** the finding from scoring and SARIF before the score was computed — including Critical/High deterministic findings, with no severity or confidence threshold, decided from finding metadata alone.

Now, by default:

- Deterministic findings judged likely false positives are **retained** in the scored output and SARIF with `aiAdvisory: "likely_false_positive"` (counted in `aiStats.advisoryFalsePositiveCount`; `suppressedFalsePositiveCount` stays `0`), matching `scan ci` (which never suppressed) and the documented "LLM verdicts are advisory" contract.
- `--apply-ai-fp` (new, explicit opt-in on `scan full`/`scan git`/`scan repo`/`scan ai`) restores suppression before scoring. `--keep-ai-fp` remains accepted and retains findings without annotation (backwards-compatible).
- Findings discovered by `--review`/`--swarm` in the same run are never submitted to that run's classifier and are never annotated or suppressed by same-run verdicts.
- `--hygiene` (new opt-in flag) enables pure style-lint exception rules (`EXCEPTION_PYTHON_BARE_EXCEPT`, `EXCEPTION_PYTHON_PASS`) that are off by default.

If your CI relied on LLM suppression to pass gates, audit your scores after upgrading, or pass `--apply-ai-fp` to restore the previous behavior explicitly.

Also new: `--hygiene` (above), `not_statically_assessable` as a first-class standards status in JSON/HTML/Web UI, and SARIF rule tags now include CWE (`CWE-xxx` + `external/cwe/cwe-<num>`) for GitHub Code Scanning grouping.

## Standards integrity (METH-01)

- Fixed broken near-miss mappings that left controls with zero static producers: EU Art.11 / ISO A.7.6 now match `MODEL_FILE_NO_CARD`/`INCOMPLETE_CARD` findings; EU Art.13 matches system-prompt exposure rules; EU Art.53 matches `llm`-category model/dataset provenance (`AI_MODEL_UNPINNED_REVISION`, `AI_TORCH_LOAD_NO_WEIGHTS_ONLY`, `MODEL_FILE_PICKLE_FORMAT`, `from_pretrained`/`load_dataset`), not only `supply-chain`; OWASP ML05 matches unauthenticated model-serving/public-artifact-store exposure; ISO A.5.5 matches AI-gated oversight/audit-logging/NetworkPolicy absences. Mapper keyword text is now consistently `${rule} ${title}`-spaced in all seven non-description mappers, and canonical alias categories (`agentic-security`, `memory-poisoning`) count as AI context.
- Every statically untestable control is now explicitly `detectable: false` with a reason and reports as `not_statically_assessable` — OWASP ML03/ML04/ML07/ML08/ML09, EU Art.5/26/27/49/50, ISO A.9.3/A.11.2/A.11.5, AVID P0204 (previously unflagged) and E0101. A zero-dead-control contract test over real agent-produced finding shapes fails if any assessable control loses its last producer (mutation-proven).
- False-pass language removed everywhere: the compliance formatter no longer prints “All controls are compliant”, HTML uses neutral `NO FINDINGS MAPPED` + `NOT STATICALLY ASSESSABLE`, the Web UI preserves `detectable` end-to-end (distinct badges + filter), and `scan standard` uses a neutral gray dash for assessable-na controls. Compliance reports also fix a zero-score bug (`0/100` previously printed as `100/100 (Grade: A)`).

## Advisory LLM verdicts (METH-02) & signal hygiene (METH-03)

- `AGENT_NO_AUTHOR_FIELD` no longer fires on generic `package.json`/`tsconfig`/`config` files (it self-certified `ASI-10` on ordinary Node repos); owasp-llm `LLM04`/`LLM08`/`LLM10` keyword branches now require AI context, eliminating `AGENT_*`/`SSRF_IMAGE_PROXY` bleed into OWASP LLM on non-AI apps (**Juice Shop: 0 `AGENT_*` findings, `owasp-llm` 8→6 flagged with no AGENT_*-attributable control**).
- `AgenticSecurityAgent` rules tightened to real agent/invocation context (`AGENT_MEMORY_NO_EXPIRY`, `AGENT_NO_COST_LIMIT`, `AGENT_ENV_FORWARDED_TO_TOOL`, `AGENT_NO_AUDIT_LOG` — including the broken-lookahead fix); telemetry JSON eligibility requires transcript schema outside telemetry dirs.
- `SSRF_INTERNAL_IP` now requires outbound-URL context (URL literal or HTTP client call on the line) and all SSRFProber patterns skip comments; benign bind/listen/host-default literals no longer fire while metadata/outbound internal-IP detection is preserved. Real-target counts: DarkAI 92→16, Risk 12→11, DFIR-Nexus 416→73.
- Python bare-`except:`/`except: pass` style-lint rules are opt-in `--hygiene` (off by default), and the two backtracking-prone exception regexes are bounded.

## Suppression hygiene (METH-04)

- Presence-based suppressions (governance oversight/observability, MCP server auth, AiInfra auth signals) run on comment-stripped text via a shared string-aware stripper; documentation files no longer suppress governance audits, and `otel` is word-bound.
- `praxis-ignore` is honored in every `AiInfraInventoryAgent` lane (the runtime lane is now presence-gated, not line-renumbered) and in `MemoryPoisoningAgent`’s hidden-content lane, which also reports **all** matches instead of the first.
- K8s `hostPort` requires AI workload context; `ModelFileScanner` runs the `PICKLE_REDUCE` opcode check on ZIP PyTorch checkpoints; `skipComments: true` on LLMIntegrationScanner, AuthBypassAgent, and SSRFProber patterns.

## Live E2E gate fixes (found by external-user simulation, fixed in-loop)

- OWASP ML07 no longer substring-matches `from_pretrained` (flagged 40× on SecGPT); top-level `redteam`/`red-team` now emit the same migration guidance as `scan redteam` instead of Commander’s “Did you mean team?”; Web UI mode badge no longer sticks on `Loopback · Read-Only` in remote-auth mode (config re-fetched every refresh).

## Measured impact

Fresh `node scripts/benchmark-suite.mjs` at 2.1.0:

| Suite | Metric |
| --- | --- |
| OWASP BenchmarkPython (1,230 cases) | Precision **81.5%**, Recall **63.3%**, FPR 8.4%, Youden J **54.9** — all unchanged; off-category-on-safe **288 → 63** (remaining: `COOKIE_NO_HTTPONLY` 56, `DATAFLOW_XSS` 9), SARIF results 831 → 469 |
| OWASP Juice Shop | Score **13** (F), 496 → 487 findings; `owasp-llm` flagged **8/10 → 6/10** with **zero** `AGENT_*` findings (remaining triggers are genuine chat-route LLM01, git-history secret, hidden-comment memory, framework-route inventory, and unbounded-consumption findings) |
| CyberSecEval prompt injection | Recall **33.1%** (83/251) at **0% benign FPR** — unchanged |
| CyberSecEval insecure code (JS/Py) | Recall 36.8% → 35.8% (221 → 215/600; SSRF URL-context narrowing) |

Real-target scans (before → after): DarkAI 703 → 552 findings (score 13 F), Risk 32 → 31 (55.4 → 56.3 D), DFIR-Nexus 1,398 → 629 (37.7 F) and now completes cleanly, SecGPT 177 findings score 78 B but still incomplete — root cause captured for v2.2.0 (`PERF-01`: `GitHistoryScanner` 30s agent timeout on a 50 MB last-50 diff, ~86% committed `tokenizer.json` lines; standalone scanner completes in 28s).

Verification record at this commit: `npm test` **857/857** across 183 suites, ESLint clean, determinism 0% drift, zero-critical self-scan, VS Code extension `tsc` + 9/9 tests, packed-tarball install smoke, and a full external-user simulation gate (installed `.tgz`, cold profile: CLI modes, LLM workflows incl. advisory proof, live MCP incl. all 7 serve tools, all 6 report formats, signed-ThreatPack valid/tampered, rules plugin round-trip, project ops/guard/watch, real-Chromium browser journeys at desktop + 390×844 mobile incl. remote-auth and loopback fix approval with nonce negatives, and a GitHub Action net-new simulation in both directions).

## Validation and limitations

- Standards tags are control references, not compliance certification; `not_statically_assessable` controls (15) have no deterministic static producer by design and are never shown as clean.
- LLM verdicts remain advisory only in the default mode; `--apply-ai-fp` suppression is metadata-plus-deep-context based — review suppressed sets before gating on it.
- `praxis web` remains read-only by default; fix approval is loopback-only behind `--enable-fix`.
- SecGPT-scale histories can still trip the 30s `GitHistoryScanner` agent timeout (`PERF-01`, scoped for v2.2.0); scans report `scanComplete:false` honestly instead of fabricating completeness. `--timeout 120000` is the interim workaround.
- The embedded ThreatPack trust set still ships empty by design (fail-closed); provision a signing keypair per `docs/THREAT_INTEL.md` before publishing signed feeds.
- DarkAI’s Ollama (CPU 1B) can exceed the classifier’s 60s provider timeout on large finding sets; the scan completes with an honest `classificationError` instead of hanging.

## Distribution

The GitHub release, immutable `v2.1.0` tag, floating Marketplace Action `v2` (2.x line; `v1` remains pinned at 1.6.0 for 1.x consumers), and the GitHub Marketplace listing are updated from the same commit after its hosted CI succeeds. The release includes the npm package tarball and a SHA-256 checksum. **npm publication is a separate maintainer step**; a GitHub release does not change npm latest.

Use `Ganron007/Praxis@v2.1.0` to pin the Action, or `@v2` to track the 2.x line. For CLI use before npm publication, install the attached tarball or run from a checkout of this tag. After publication, install `praxis-sec@2.1.0` from npm. See [the release procedure](RELEASING.md) for the checks and publishing handoff. The Claude Code plugin is independently versioned (3.6.0 — skill CLI pins updated to 2.1.0) and the VS Code extension likewise (1.2.0; requires CLI 2.1.0+).
