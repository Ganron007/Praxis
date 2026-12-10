# Praxis 1.3.0

This release aligns Praxis strictly with its product: a pure AI/LLM/ML
standards-based static risk and vulnerability scanner for AI applications,
components, and infrastructure, paired with targeted SAST for JS/TS and Python.
It supersedes the planned 1.2.5 (skipped). Live runtime pentesting remains
RedStrike's role; `praxis redteam <endpoint>` is a deprecated compatibility
shim scheduled for removal at the next major version.

- **Product alignment.** `praxis scan ai` is the primary static AI risk pack
  (`scan redteam` remains a compatibility alias) and the static scanner formerly
  branded as red-teaming is renamed `LLMIntegrationScanner`. Generic web
  findings no longer inflate AI standards counts: all eight standard mappers
  now gate on verified AI context, and framework-route/OpenAPI inventory is
  scoped to AI-bearing files and repos (BenchmarkPython off-category hits on
  safe files: 778 → 321).
- **Standards depth (STD-01…05).** Prompt-injection and system-prompt hygiene
  across Python and JS/TS (f-strings, `.format()`, concatenation, scope-resolved
  parameter flows); model/dataset provenance (40-hex revision pinning, checksum
  awareness, `weights_only=True`, complete model-card fields); improper output
  handling, excessive agency, and per-store RAG tenant/sanitization correlation;
  LLM09 grounding checks and LLM10 bounds requiring *both* token and timeout
  limits; AI infrastructure posture across Docker, Compose, Kubernetes, Helm,
  and Terraform (unauthenticated services, privileged containers, public
  artifact stores).
- **Targeted SAST engine.** Parser scope completion (shorthand methods,
  callback arrows, Python `with`/`try` bodies), import-resolved cross-module
  dataflow (aliases and namespaces resolved to their defining module;
  ambiguous bare names resolve to unknown rather than guessing), destructuring
  taint, CWE-328 weak-hash detection, and wider sink coverage (axios SSRF,
  `connection.execute` SQL, `innerHTML`, unsafe YAML/pickle variants).
- **Provenance and partial-scan honesty.** Every finding carries its `source`
  (producing agent, secret scanner, governance audits, LLM whole-file review)
  through CLI JSON, SARIF, caches, and the Web UI. Skipped agents are named in
  all JSON surfaces. Partial scans (agent timeouts, failed dependency audits)
  surface `scanComplete`/`scanErrors` everywhere — CLI exit codes, Web job
  badges/toasts/roster, HTML incomplete banners — and never write score
  history. The Web UI Findings tab groups and filters per source; the Standards
  tab covers all eight standards with a synced scan selector, per-source and
  status filters, and per-control breakdowns grouped by source.
- **Core completeness.** Polling watcher implemented (`watch --poll` with
  auto-fallback); local skills in `scan-skill --all` are actually analyzed;
  swarm mode covers all 28 agent classes with an enforced budget; the LLM
  caches back every deep path (`scan full`, `scan ai`, `scan ci` — repeat runs
  make zero LLM calls for unchanged findings); AWS/Twilio secret verification
  is pair-aware (SigV4 STS / Account SID+token) with explicit `unverifiable`
  status; threat-intel extra secret rules are consumed in Phase-1 scanning
  under ReDoS-safe compilation, caps, and curation gates (generic duplicates
  and bare-entropy branches such as `[a-fA-F0-9]{40}` are excluded); the EAA
  technique catalog is loaded and stamped onto findings; ThreatPack 1.2 seeds
  gateway signatures from a single data source; stale/missing intel feeds
  produce `scanWarnings` instead of silently degrading enrichment.
- This release also lands the accumulated 1.2.x reliability work: unified scan
  core and output pipeline, JSON/SARIF stdout purity, deterministic scans,
  secret redaction at creation and cache boundaries, delegated-event Web UI
  with session auth, and the contract/regression test suites.

## Validation and limitations

Release validation covers the full CLI test suite (673 tests), lint with zero
warnings, scan determinism (0% drift; 117 distinct identities across 175 raw
findings on this repo), a zero-critical self-scan, the VS Code extension
compile + tests (1.1.0), and installed-package smoke tests (redaction +
reproducibility). Benchmarks: OWASP BenchmarkPython 76.9% precision / 55.1%
recall / 9.6% FPR (Youden J=45.4; previously 31.6% recall, J=26.2); Juice Shop
516 findings, score 13; CyberSecEval prompt-injection recall 5.2% at 0% benign
FPR, insecure-code recall 38.5%. Live targets were verified in both CLI and
Web UI: DarkAI (score 13/F; Docker stack healthy, MCP live fuzz 2/2 with no
stack leak) and SecGPT (score 65/C on complete runs; runs where the
GitHistoryScanner exceeds its 30s timeout return named partial results).

Known limitations carried into this release, documented in the project tracker:
BenchmarkPython `cmdi` false-positive rate and `codeinj` precision remain weak;
CyberSecEval prompt-injection recall is low against context-free payloads; the
parser remains a custom tokenizer/scope engine (a parity-gated acorn migration
is planned, not shipped here); the deprecated redteam endpoint shim is removed
at the next major version. A self-scan score is not a measurement of scanner
accuracy, and standards tags are control references, not compliance
certification.

## Distribution

The GitHub release, immutable `v1.3.0` tag, and floating Marketplace Action `v1`
are prepared from the same commit after its hosted CI succeeds. The release
includes the npm package tarball and a SHA-256 checksum. **npm publication is a
separate maintainer step**; a GitHub release does not change npm latest.

Use `Ganron007/Praxis@v1.3.0` to pin the Action. For CLI use before npm
publication, install the attached tarball or run from a checkout of this tag.
After publication, install `praxis-sec@1.3.0` from npm. See [the release
procedure](RELEASING.md) for the checks and publishing handoff. The Claude Code
plugin is independently versioned (3.1.0) and the VS Code extension likewise
(1.1.0).
