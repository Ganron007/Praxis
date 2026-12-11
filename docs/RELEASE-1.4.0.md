# Praxis 1.4.0

Contract hardening & signal precision on top of 1.3.0. This release eliminates
the internal contract drift behind recurring agent bugs and cuts false-positive
noise in the two weakest benchmark categories, with before/after parity
recorded at every step. No new user-facing commands; behavior changes are
listed under Validation and limitations.

- **Canonical rule schema (`CODE-06`).** Every rule table — `patterns.js`
  included — now uses one shape, `{ rule, title, regex: RegExp, severity, … }`.
  Dual-field fallbacks (`pattern` vs `regex`, `name` vs `rule`, string vs
  RegExp) are deleted; `validateRuleRecord` fails fast on legacy variants.
  Portable export ids are unchanged for surviving rules.
- **Canonical enums (`DES-05`).** Finding categories, severities, and
  standards tags are validated at creation time in `BaseAgent`; unknown
  categories throw in `ScoringEngine` instead of silently misrouting to the
  injection bucket. ASI tags normalize (`ASI-01` → `ASI01`). Legal/IP findings
  now score under `config` instead of the previous silent `injection` default.
- **Single rule ownership (`DES-06`).** Agents own code-level rule families;
  `patterns.js` owns secrets only — the duplicated `SECURITY_PATTERNS` table
  (XSS/eval/SQLi/cmdi/pickle/CORS copies) is deleted, and lightweight flows
  (`score`, `watch`, `scan secrets`) compose the agent tables instead.
  Merge-point deduplication collapses same file+line+CWE duplicates under
  different rule IDs to the highest-severity finding. Portable export:
  423 → 405 rules (the 18 removed copies are the agent-owned originals).
- **Uniform agent I/O (`DES-08`).** All agents read through size-capped
  `BaseAgent` helpers; caller-globbed discovery (endpoint configs, agent
  configs) passes through symlink/size/`.praxisignore` filtering;
  `GitHistoryScanner` now honors `.praxisignore` for diff paths like every
  other scanner. `praxis-ignore` suppression is regression-tested end-to-end.
- **Unified LLM provider contract (`DES-04`).** `completeStructured` exists on
  every provider (native delegation where supported, validated JSON fallback
  elsewhere); `model`/`baseUrl`/`jsonMode` precedence is consistent; every
  fetch carries an abort timeout; Google honors `baseUrl` overrides.
- **Observability & stale-reference sweep (`CODE-07`, `CODE-04`).** Bare
  `catch {}` blocks in the orchestrator, supply-chain, and deep-analysis paths
  now log under `--verbose`/`PRAXIS_DEBUG` via `logSwallowed`. All printed
  command hints were swept against the command registry (e.g. `praxis agent`
  → `praxis fix`) and are pinned by a contract test; `fix env-template` gained
  the `--force` overwrite flag its warning already promised.

## Detection precision (`QUAL-01`, `QUAL-02`)

Dataflow analysis now tracks provenance soundly enough to suppress coarse
regex findings on provably-safe sink lines: known-safe composition,
conditional-assignment joining (a conditional overwrite no longer clobbers
taint), dead-constant-branch elimination in *both* directions, escaped-quote
constant folding, plain-string-literal validation guards at eval sinks, and
ConfigParser store tracking. Off-category tagging was tightened where the
per-rule report demonstrated false triggers: LLM05 no longer fires on generic
unescaped-output wording without AI context, framework-route inventory counts
AI-signal routes only on repo-level adjacency, and workflow token-forwarding
requires MCP/agent context in the workflow file.

Measured on OWASP BenchmarkPython (before → after): precision 76.9% → 81.5%,
recall 55.1% → 63.3%, FPR 9.6% → 8.4%, Youden J 45.4 → 54.9, off-category
on safe files 321 → 288. `cmdi`: precision 56.3% → 90.0%, FPR 100% → 14.3%
(7 FPs → 1, TPs held at 9). `codeinj`: precision 38.2% → 88.2% (FPs 21 → 2,
TPs 13 → 15). Juice Shop: 516 → 488 findings at the same score 13 (duplicates
removed), owasp-llm flagged controls 9 → 8. DarkAI remains score 13 complete;
SecGPT runs are unchanged (partial runs name the GitHistoryScanner timeout,
as before). CyberSecEval prompt-injection recall is unchanged at 5.2% with
0% benign FPR; its insecure-code pattern-presence score moves 38.5% → 37.0%
because provably-constant eval arguments are no longer flagged — the
flow-based benchmarks above are the gating measurements for this release.

## Validation and limitations

Release validation covers the full CLI test suite (704 tests, including 29 new
sprint contract/regression tests), lint with zero warnings, scan determinism
(0% drift; 112 distinct identities across 173 raw findings on this repo), a
zero-critical self-scan, the VS Code extension compile + tests (1.1.0,
unchanged this release), and installed-package smoke tests. An independent
audit pass re-verified every ticket against fresh runs and closed the
residuals it found.

Known limitations: BenchmarkPython `cmdi` still has one list-form false
negative family and two residual FPs across `cmdi`/`codeinj`; CyberSecEval
prompt-injection recall remains low against context-free payloads; the parser
remains a custom tokenizer/scope engine (the parity-gated Acorn migration is
scheduled for 1.5.0); the deprecated `praxis redteam` shim is removed at 2.0.
A self-scan score is not a measurement of scanner accuracy, and standards tags
are control references, not compliance certification.

## Distribution

The GitHub release, immutable `v1.4.0` tag, floating Marketplace Action `v1`,
and the GitHub Marketplace listing are all updated from the same commit after
its hosted CI succeeds. The release includes the npm package tarball and a
SHA-256 checksum. **npm publication is a separate maintainer step**; a GitHub
release does not change npm latest.

Use `Ganron007/Praxis@v1.4.0` to pin the Action. For CLI use before npm
publication, install the attached tarball or run from a checkout of this tag.
After publication, install `praxis-sec@1.4.0` from npm. See [the release
procedure](RELEASING.md) for the checks and publishing handoff. The Claude Code
plugin is independently versioned (3.2.0 — skill CLI pins updated to 1.4.0)
and the VS Code extension likewise (1.1.0, unchanged; requires CLI 1.4.0+).
