# Praxis 2.0.0

Breaking surface cleanup on top of 1.6.0. `CORE-10` executes the
long-scheduled removal of the deprecated red-team compatibility surface.
Praxis is a static AI/LLM/ML security scanner; live runtime
red-teaming/pentesting belongs to **RedStrike**, and the deprecated
endpoint prober that blurred that boundary is gone. No scanner behavior
changes: detection is bit-identical to 1.6.0.

## Breaking Changes & Migration Guide

| Before (removed in 2.0.0) | After |
| --- | --- |
| `praxis redteam <endpoint>` (deprecated dynamic endpoint prober) | **RedStrike** (active runtime red-teaming & exploitation) |
| `praxis scan redteam <path>` (compat alias) | `praxis scan ai <path>` |
| `praxis red-team <path>` (legacy alias) | `praxis scan ai <path>` |
| `import { LLMRedTeam }` (SDK export) | `import { LLMIntegrationScanner }` |

- Invoking any removed spelling now fails fast with a clean
  `error: unknown command ...` (exit 1, no stack trace); `scan redteam`
  additionally points at `scan ai`. Scripts and CI jobs using the old
  spellings must be updated before upgrading.
- The `LLMRedTeamEngine` live prober (`probeEndpoint` +
  `DYNAMIC_REDTEAM_PROBES`) is deleted. The static
  `LLMIntegrationScanner` agent that powers `scan ai` is unchanged.
- Unchanged, deliberately: `praxis agents audit --red-team` (agent-config
  self-test simulation — a distinct, active feature), all `scan ai`
  flags and coverage, and every other command.

## Measured impact

Detection is unchanged: BenchmarkPython bit-identical to 1.6.0 (precision
81.5%, recall 63.3%, FPR 8.4%, Youden J 54.9, off-category 288;
`cmdi`/`codeinj` unchanged). CyberSecEval prompt-injection recall stays
33.1% (83/251) at 0% benign FPR; insecure-code recall 37.0%. DarkAI
remains score 13 complete (582 findings; 613 via Web UI including tests).
Juice Shop score 13 (496 harness / 831 full-scan, CLI≡Web exact). SecGPT
partial runs unchanged (73/210, named GitHistoryScanner timeout).

Pre-release validation included a hostile audit of the removal (repo-wide
sweep: zero remaining instructional `redteam` references outside migration
notes, negative tests, and historical records) and a 100% live E2E pass
against SecGPT, DarkAI (static + 12 healthy Docker containers incl. live
`darkai-mcp :8300` and Ollama), and Juice Shop — every command, format,
MCP tool/transport, browser journey (incl. loopback fix approval and the
portfolio heatmap), and the Action net-new/inline-suggestion simulation —
with zero console/network errors in the browser.

## Validation and limitations

Release validation covers the full CLI test suite (782 tests, including
CODE-04 registry contracts pinning the removed spellings to clean
unknown-command errors), lint with zero warnings, scan determinism
(0% drift), a zero-critical self-scan, the VS Code extension compile +
tests (1.1.0, unchanged this release), and installed-package smoke tests
(cold-cache `--no-ai` scan with secret redaction; remote ThreatPack
overlays remain fail-closed offline, bundled seed authoritative).

Known limitations: this is a breaking major release only in command
surface — pin `Ganron007/Praxis@v1` (remains at 1.6.0) or a 1.x tag if you
cannot migrate immediately. The embedded ThreatPack trust set ships empty
by design (maintainer provisions a signing keypair; unsigned remote
overlays are rejected). Web fix approval remains loopback-only. A
self-scan score is not a measurement of scanner accuracy, and standards
tags are control references, not compliance certification.

## Distribution

The GitHub release, immutable `v2.0.0` tag, floating Marketplace Action
`v2` (new for the 2.x line; `v1` remains pinned at 1.6.0 for 1.x
consumers), and the GitHub Marketplace listing are updated from the same
commit after its hosted CI succeeds. The release includes the npm package
tarball and a SHA-256 checksum. **npm publication is a separate maintainer
step**; a GitHub release does not change npm latest.

Use `Ganron007/Praxis@v2.0.0` to pin the Action, or `@v2` to track the
2.x line. For CLI use before npm publication, install the attached
tarball or run from a checkout of this tag. After publication, install
`praxis-sec@2.0.0` from npm. See [the release procedure](RELEASING.md) for
the checks and publishing handoff. The Claude Code plugin is independently
versioned (3.5.0 - skill CLI pins updated to 2.0.0) and the VS Code
extension likewise (1.1.0, unchanged; requires CLI 2.0.0+).

## Final pre-publish QA fixes

A full pre-publish certification pass (real-target scans of SecGPT,
DarkAI, Risk, and DFIR-Nexus plus remote-Git parity, live LLM lanes,
sandboxed threat-intel refresh, Ed25519 signing verification, and a
real-browser Web UI audit) landed six fixes on top of the release-prep
commit before npm publication:

- **Standards accuracy:** a bare `supply-chain` category no longer tags
  ML-supply-chain controls (LLM03, AML.T0010, ML06, and peers) without AI
  context, so generic dependency findings in non-AI apps no longer inflate
  AI standards counts.
- **Clear false-positive fixes:** Python `model.eval()` method calls are
  no longer flagged as code injection; English f-string prompts
  (`Delete {n} cases?`, `Update available: ...`) are no longer flagged as
  SQL injection (SQL grammar is now required); disabled auto-approve
  defaults (`False` / `0`) are no longer flagged as missing human
  confirmation; `with open(...)` blocks are no longer flagged as unclosed
  resources. Benchmarks are unchanged (BenchmarkPython P81.5/R63.3/FPR8.4;
  CyberSecEval prompt-injection recall 33.1% at 0% benign FPR).
- **Reliability:** the findings cache now invalidates when bundled data
  corpora change (it was keyed on tool version only); `fix quick` dedupes
  overlapping secret-pattern edits so `praxis fix undo` restores
  byte-exactly; the LLM verdict cache is partitioned by model; SARIF
  results carry the producing-agent `source` property; piped
  `report checklist` answers are no longer dropped; `fix interactive`
  gained the missing `--base-url` option. AWS's documented example secret
  key is now catalogued alongside the documented example access key.
- **Web UI:** the Standards matrix shell cards were destroyed by the
  empty-state render and never appeared after a scan (fixed by toggling
  visibility instead of replacing content), and a stale fix-preview modal
  could survive a successful apply (fixed by removing all preview modals
  on close). The Claude plugin is bumped to 3.5.0 for the 2.0.0 skill
  pins.
