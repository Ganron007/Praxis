# Praxis 1.6.0

Platform workflows, trust, and organization visibility on top of 1.5.0.
Remote ThreatPacks are now Ed25519-signed and fail-closed, the Web UI gains
opt-in loopback-only fix approval behind single-use nonces, the GitHub
Action posts inline autofix suggestions, and a multi-repo Portfolio view
aggregates baselines across projects. The scanner cores are unchanged:
every benchmark is bit-identical to 1.5.0.

- **Signed ThreatPacks (`FEAT-03`).** Remote ThreatPack overlays must carry
  a valid Ed25519 signature from a trusted key, mirroring the MCP trust
  registry model: public keys in `cli/data/trusted-signing-keys.json`
  (integrity-pinned by embedded SHA-256; tamper ⇒ no key trusted) plus
  optional `PRAXIS_THREATPACK_TRUSTED_KEYS` env anchors. Verification runs
  over a canonical projection of exactly `{version, probes, eaa,
  gateways}`; missing, forged, tampered, or untrusted signatures reject the
  whole overlay and surface a `threatpack-signature` scan warning — the
  bundled seed stays authoritative offline. The embedded key set ships
  empty (fail-closed by default); maintainers sign offline with
  `scripts/sign-threatpack.mjs` and embed only the public half. See
  `docs/THREAT_INTEL.md`.
- **Web-UI fix approval (`FEAT-01`).** Opt-in `--enable-fix`, hard-refused
  on any non-loopback bind (`127.0.0.1`/`::1`/`localhost` only). The flow
  is preview-before-write: the server cross-checks the finding against its
  stored report, builds a plan with the shared CLI planner, and returns the
  diff with a **single-use nonce** (5-minute TTL) bound to the plan and the
  file's content hash. Apply consumes the nonce, re-checks hash and plan
  validity, writes through `applyPlan`, and ledgers to the same
  `.praxis/fixes.jsonl` the CLI undo reads. Default remains strictly
  read-only (endpoints 404). Threat model: `docs/design/WEB-UI.md` §2.1,
  updated before the code.
- **PR inline suggestions (`FEAT-04`).** New Action inputs
  `inline-suggestions` (default true) and `inline-suggestion-rules`. Inline
  `suggestion` blocks are posted in one COMMENT review only for
  deterministic autofix rules (optional allowlist narrows further) on
  lines present in the PR diff; everything else stays in the summary
  comment. Posting failures degrade to workflow warnings and never affect
  the gate.
- **Multi-repo portfolio (`FEAT-05`).** `GET /api/portfolio` aggregates
  per-project baselines (score, findings by severity/source/category) from
  in-memory jobs with on-disk report fallback; missing baselines report
  `no-baseline` and >7d reports report `stale` — never fabricated. The
  Portfolio tab renders fleet totals and a projects × categories heatmap
  with drill-down into per-source findings.

## Measured impact

Detection is unchanged: BenchmarkPython bit-identical (precision 81.5%,
recall 63.3%, FPR 8.4%, Youden J 54.9, off-category 288; `cmdi`/`codeinj`
unchanged). CyberSecEval prompt-injection recall stays 33.1% (83/251) at
0% benign FPR; insecure-code recall 37.0%. DarkAI remains score 13
complete (582 findings; 613 via Web UI including tests — CLI≡Web parity
verified per-source). Juice Shop score 13 (496 harness / 831 full-scan
findings, CLI≡Web exact). SecGPT partial runs unchanged (73/210, named
GitHistoryScanner timeout).

A pre-release skeptical audit found and fixed one trust-chain break before
this gate: the intel merge dropped the signature envelope, so no signed
feed could survive `intel update` (canonical projection + passthrough
restored, chain-tested). A 100% live E2E pass against SecGPT, DarkAI
(static + 12 healthy Docker containers incl. live `darkai-mcp`), and Juice
Shop — every command, format, MCP tool, browser journey (incl. real-browser
fix approval and portfolio heatmap), and the Action net-new/suggestion
simulation — passed with zero console/network errors in the browser.

## Validation and limitations

Release validation covers the full CLI test suite (784 tests, including
signed-ThreatPack forgery suites, Web fix nonce/bind security suites,
Action suggestion gating + full runAction simulation, and portfolio
aggregation/route tests), lint with zero warnings, scan determinism
(0% drift), a zero-critical self-scan, the VS Code extension compile +
tests (1.1.0, unchanged this release), and installed-package smoke tests
(cold-cache `--no-ai` scan with secret redaction — remote ThreatPack
overlays remain fail-closed offline, bundled seed authoritative).

Known limitations: the embedded ThreatPack trust set ships empty —
maintainers must provision a signing keypair (public half embedded,
private half offline) before signed remote overlays can apply; unsigned
feeds are rejected by design. Web fix approval is loopback-only and
in-memory-nonce based (restart invalidates previews); remote fix
application remains out of scope until real auth exists. Inline
suggestions require the PR diff context; findings outside the diff stay
summary-only. The deprecated `praxis redteam` shim is removed at 2.0.
A self-scan score is not a measurement of scanner accuracy, and standards
tags are control references, not compliance certification.

## Distribution

The GitHub release, immutable `v1.6.0` tag, floating Marketplace Action
`v1`, and the GitHub Marketplace listing are all updated from the same
commit after its hosted CI succeeds. The release includes the npm package
tarball and a SHA-256 checksum. **npm publication is a separate maintainer
step**; a GitHub release does not change npm latest.

Use `Ganron007/Praxis@v1.6.0` to pin the Action. For CLI use before npm
publication, install the attached tarball or run from a checkout of this
tag. After publication, install `praxis-sec@1.6.0` from npm. See [the
release procedure](RELEASING.md) for the checks and publishing handoff. The
Claude Code plugin is independently versioned (3.4.0 — skill CLI pins
updated to 1.6.0) and the VS Code extension likewise (1.1.0, unchanged;
requires CLI 1.6.0+).
