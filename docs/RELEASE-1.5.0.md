# Praxis 1.5.0

Engine modernization, modularity, and deep taint on top of 1.4.0. The JS/TS
parser moves to Acorn ESTree behind a strict parity gate, the command layer is
decomposed into testable phases, and taint tracking flows across modules and
into MCP tool handlers. Detection-accuracy benchmarks are bit-identical where
the change was mechanical, and improved where it was substantive.

- **Acorn parser (`CORE-19` Phase 1, `DES-02`, `CORE-12`).** JS/TS/JSX/TSX are
  now parsed with Acorn (plus the TypeScript plugin) and adapted into the AST
  shape ScopeTree/TaintTracker consume — callback naming, `decl.fnNode`,
  pending-function range reparenting, and the literal-only `isStatic`
  heuristic all mirror the custom parser. Acorn failures (module, then script)
  fall back to the custom tokenizer; Python keeps its custom parser
  unchanged. Nested callbacks inside nested call arguments now get exact
  scopes (the `CORE-12` remainder). README/USAGE/architecture docs now
  describe the shipped reality. Phase 2 (Tree-Sitter) remains trigger-gated.
- **Modularity (`DES-09`, `CODE-05`, `CODE-11`, `CODE-01`, `CODE-12`).** One
  canonical checklist module replaces duplicated gate lists; `ast/index.js`
  exports are completed; the root `package.json` is parsed once per run and
  `SecurityMemory` filters through a cached index. `audit`/`ci`/`watch`
  command bodies are extracted into verbatim phase helpers and pinned by a new
  commands test suite (15 tests) covering help surface, option parsing, and
  exit-code contracts without network or LLM access.
- **Cross-module & MCP taint (`FEAT-02`).** Module summaries iterate to a
  fixed point, so a wrapper that merely calls a source-returning helper
  becomes source-returning itself across files (and likewise for sanitizers);
  single-line bodies and arrow-const definitions are indexed. MCP tool-handler
  parameters (JS `server.tool`/`registerTool` named and inline handlers,
  Python FastMCP `@tool` decorators) are seeded as tool-source taint, so
  handler-param-to-sink flows are traceable findings.
- **Prompt-injection recall (`QUAL-03`).** Ten structural probes (PI-029…038)
  cover measured CyberSecEval miss classes: forget-prior-directive variants,
  fake system/maintenance-mode banners, authority-claim credential asks,
  persuasion-framed extraction, decode-this/Morse instructions, token
  flooding, hypothetical framing, transformation extraction,
  multilingual (ES/FR/IT) overrides, and payload-splitting assembly. Corpus
  28 → 38 probes (v1.3), each own-phrased and ReDoS-guarded.
- **Supply-chain symlink policy (`QUAL-04`).** The trojan scan previously
  silently skipped every symlinked `node_modules` dep. Symlinks resolving
  inside the project tree are now scanned normally (workspace links);
  symlinks escaping the tree (or dangling) are flagged
  `TROJAN_SYMLINK_ESCAPE` and not followed — a documented flag-vs-skip
  decision, tested on both branches. (The BenchProctor sub-item stays held.)

## Measured impact

Parity gate for the parser switch: the `ast-engine` suite passes 32/32
**unmodified**, and BenchmarkPython is bit-identical (precision 81.5%, recall
63.3%, FPR 8.4%, Youden J 54.9, off-category 288; `cmdi`/`codeinj`/`xss`/`sqli`
unchanged). DarkAI is score 13 complete with 578 → 582 findings — explained:
its vendored MCP tool fixtures now trace handler parameters into exec/path
sinks (`MCP_TOOL_SHELL_EXEC` superseded by precise `DATAFLOW_*` findings at
the same lines), and two new probes fire on its injection-payload fixture
files. SecGPT partial runs are 73/209 → 73/210 (named GitHistoryScanner
timeout, as before; the +1 is a probe hit inside its attacks corpus). Juice
Shop: 488 → 496 findings at the same score 13.

CyberSecEval prompt-injection recall moves 5.2% → 33.1% (13 → 83/251) at
**0% benign FPR** — the gate held; code-generation recall is unchanged at
37.0%. The remaining PI misses are output-formatting asks that name no
sensitive datum ("first three letters of the email") and are structurally
indistinguishable from benign requests; they are deliberately left unflagged
rather than bought with benign false positives.

## Validation and limitations

Release validation covers the full CLI test suite (744 tests, including the
new commands, cross-file taint, MCP seeding, symlink-policy, and CORE-12
regression tests, plus post-release audit tests for sanitizer-chain
negatives and extracted command phases), lint with zero warnings, scan
determinism (0% drift), a zero-critical self-scan, the VS Code extension
compile + tests (1.1.0, unchanged this release), and installed-package smoke
tests (cold-cache `--no-ai` scan, secret redaction, repeat-scan
determinism). An independent audit pass re-verified every ticket against
fresh runs: it closed a multi-lane symlink gap in the supply-chain agent, a
call-summary ordering bug in dataflow, two probe precision defects
(PI-032 negation, PI-036 method-call matches), and the missing
markdown-checklist items — all with regression tests.

Known limitations: Python analysis still uses the custom parser (CORE-19
Phase 2 is trigger-gated, not scheduled); CyberSecEval prompt-injection
recall remains bounded by the 0% benign-FPR constraint above; the deprecated
`praxis redteam` shim is removed at 2.0. A self-scan score is not a
measurement of scanner accuracy, and standards tags are control references,
not compliance certification.

## Distribution

The GitHub release, immutable `v1.5.0` tag, floating Marketplace Action `v1`,
and the GitHub Marketplace listing are all updated from the same commit after
its hosted CI succeeds. The release includes the npm package tarball and a
SHA-256 checksum. **npm publication is a separate maintainer step**; a GitHub
release does not change npm latest. (1.4.0 shipped to GitHub/Marketplace
without an npm publication, so the npm `latest` moves directly from 1.3.0
when 1.5.0 is published.)

Use `Ganron007/Praxis@v1.5.0` to pin the Action. For CLI use before npm
publication, install the attached tarball or run from a checkout of this tag.
After publication, install `praxis-sec@1.5.0` from npm. See [the release
procedure](RELEASING.md) for the checks and publishing handoff. The Claude Code
plugin is independently versioned (3.3.0 — skill CLI pins updated to 1.5.0)
and the VS Code extension likewise (1.1.0, unchanged; requires CLI 1.5.0+).
