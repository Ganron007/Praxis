# Praxis 2.0.1

Praxis 2.0.1 is a non-breaking stabilization patch over 2.0.0. It fixes every runtime bug, packaging edge case, CLI/registry inconsistency, and documentation drift found by the post-2.0.0 external audit and the external-user simulation gate — including a broken programmatic entrypoint, plugin runtime crashes, secret-redaction gaps, and a first-run `intel update` that could appear hung for an hour. No detection behavior changes intentionally; benchmark scores are unchanged (see Measured impact).

## Fixed

### Programmatic API & plugins

- `cli/index.js` no longer re-exports the removed `SECURITY_PATTERNS` (importing it threw); all 28 built-in agents plus `VerifierAgent` and `DeepAnalyzer` are exported, along with `getLightweightCodePatterns`.
- Scaffolded and rule-imported `.praxis/agents/` plugins now use a legal canonical category (`config`) instead of the invalid `custom`, emit `null` instead of `""` for missing `cwe`/`owasp`, and resolve standalone import fallbacks (installed package, then local `node_modules` layout).

### Secret redaction

- Secret-rule classification now covers AWS/GCP/GitHub/provider key titles (e.g. `AWS Access Key ID`, `GCP Service Account Key`).
- `maskLineSecrets` masks symbol- and space-bearing quoted values and bare assignment RHS even when upstream stripped the raw match, consumes both quotes (no doubled trailing quotes), and redacts PEM private-key headers.
- MCP tool results (`analyze_file`, `scan_secrets`, `explain_and_fix` snippets/diffs) and `openclaw --json` findings are redacted through the central helpers, so raw secrets never reach agent transcripts or JSON consumers. The MCP hardcoded-secret pattern now also matches JSON-quoted keys, and `openclaw --json` actually discovers project files for its MCP checks.

### Web UI & fix approval

- `praxis web --host localhost --enable-fix` now binds loopback correctly (localhost normalized to `127.0.0.1`); non-loopback/`--allow-remote` enable-fix remains hard-refused.
- Fix-apply TOCTOU verification now hashes **every** file in the approved plan (including `.env.example` creations and `.gitignore` appends), not only the primary file.
- The mode badge reflects reality (`Read-Only` / `Fix Enabled (Loopback)` / `Remote Auth`) instead of always claiming read-only; no-baseline Portfolio heatmap cells are non-interactive; the Approve button disables while applying.
- `praxis fix undo <projectRoot>` documented consistently in the design doc and UI toasts.

### Verification ladder & interactive prompts

- Tier 0 is a strict Acorn syntax check for JS/TS (no silent tokenizer fallback), so broken syntax actually fails verification.
- Shared prompt readers reset their EOF latch on close, so repeated in-process invocations work; piped answers are queued instead of dropped in `fix interactive`, `fix quick`, and the REPL.
- The REPL drains an in-flight command before exiting on EOF/Ctrl-D.
- `fix --ci` residual-critical counting now uses post-fix re-scan survivors, so partially resolved files correctly fail the gate.

### SARIF, standards & scan output

- `scan standard --format sarif` emits real rule IDs (no more collapsed `"finding"`), and unknown `--format` values fail loudly with a non-zero exit.
- Compliance reports render real `f.fix` remediation text.
- `scan ai` normalizes finding paths to project-relative, records `classificationError`, and counts evaluations only after successful classification; swarm severity values are clamped instead of throwing.
- GitHub Action diff parsing resets per-file state on headers (binary/metadata lines no longer attach to the prior file), fetches a missing base SHA on shallow checkouts before diffing, and matches findings under a non-root `inputs.path`.
- ISO/IEC 42001 and MITRE ATLAS generic keyword triggers are gated behind AI context, so non-AI findings no longer inflate AI standards counts.

### Threat intel, cache & providers

- Scans no longer emit a permanent ThreatPack rejection warning when the pack came from the local bundled-seed fallback (fail-closed Ed25519 enforcement is unchanged for remote overlays).
- `intel update --only nvd` preserves previously enriched CVE details (union merge); partial NVD checkpoints surface as `partial` status.
- `listKnown()` in the MCP trust registry enforces the same integrity gate as `lookupTrust()`.
- LLM verdict cache keys are canonicalized so warm-cache secret findings hit despite redacted matched values; scan human output relativizes cached paths correctly.
- `--local` is honored by classification/review provider selection (not just deep analysis), DeepAnalyzer accepts `baseUrl || ollamaUrl`, Ollama sends `num_ctx` when configured, and OpenAI-compatible providers retry once on empty `length` finishes like the OpenAI provider.
- Cold first-run `intel update` is time-boxed instead of crawling NVD for ~1 hour.

### CLI, Windows, VS Code & registry

- `scan-mcp --json` exits 1 on critical findings; stdio probes resolve Windows `.cmd` shims without shell interpolation; probe initialize budget raised for slow-starting servers.
- `praxis project guard status` is implemented (read-only; previously it installed a hook).
- `fix quick` ledger edits chain per line so multi-secret lines undo byte-exactly, and `--all` code autofixes run even when no secrets are found.
- CLI parity: `--no-cache` on `scan ai`/`scan ci`/`ci`, `--self-test` on legacy `audit`/`openclaw`, `--out-dir` on legacy `abom`, compliance in legacy `scan-standard --format` text, dead `--trust-plugins` declaration removed from legacy `audit`, swarm spinner corrected to 28 agents, MCP setup snippet uses `agents serve`.
- Portable rule registry includes `CONFIG_PATTERNS` (441 rules, 0 invalid, 0 collisions, 0 helper-array skipped noise); duplicated `VIBE_TODO_*` definitions removed from InjectionTester (VibeCodingAgent is canonical owner).
- VS Code extension 1.1.1: Windows shim preference (`.cmd`/`.exe` over extensionless), debounced save scans, incomplete-scan warnings.

## Measured impact

Fresh `node scripts/benchmark-suite.mjs` at 2.0.1 — unchanged from the 2.0.0 baseline, confirming zero recall regression from the audit fixes:

| Suite | Metric |
| --- | --- |
| OWASP BenchmarkPython (1,230 cases) | Precision **81.5%**, Recall **63.3%**, FPR 8.4%, Youden J **54.9**, off-category-on-safe 288, SARIF results 831 |
| OWASP Juice Shop | Score **13** (F), 496 findings |
| CyberSecEval prompt injection | Recall **33.1%** (83/251) at **0% benign FPR** |
| CyberSecEval insecure code (JS/Py) | Recall 36.8% (221/600) |

Verification record at this commit: `npm test` **833/833** across 181 suites, ESLint clean, determinism 0% drift (116 identities / 185 raw findings), zero-critical self-scan, VS Code extension `tsc` + 9/9 tests, packed-tarball install smoke from a cold sandboxed profile, and a full external-user simulation (CLI, REPL, LLM lanes, live MCP, browser UI, Action net-new simulation).

## Validation and limitations

- 2.0.1 changes no detection semantics intentionally; standards gating only removes AI tags from findings that carry no AI context.
- The embedded ThreatPack trust set still ships empty by design (fail-closed); provision a signing keypair per `docs/THREAT_INTEL.md` before publishing signed feeds.
- `praxis web` remains read-only by default; fix approval is loopback-only behind `--enable-fix`.
- A self-scan score is not a measurement of scanner accuracy, and standards tags are control references, not compliance certification.

## Distribution

The GitHub release, immutable `v2.0.1` tag, floating Marketplace Action `v2` (2.x line; `v1` remains pinned at 1.6.0 for 1.x consumers), and the GitHub Marketplace listing are updated from the same commit after its hosted CI succeeds. The release includes the npm package tarball and a SHA-256 checksum. **npm publication is a separate maintainer step**; a GitHub release does not change npm latest.

Use `Ganron007/Praxis@v2.0.1` to pin the Action, or `@v2` to track the 2.x line. For CLI use before npm publication, install the attached tarball or run from a checkout of this tag. After publication, install `praxis-sec@2.0.1` from npm. See [the release procedure](RELEASING.md) for the checks and publishing handoff. The Claude Code plugin is independently versioned (3.5.1 - skill CLI pins updated to 2.0.1) and the VS Code extension likewise (1.1.1; requires CLI 2.0.1+).
