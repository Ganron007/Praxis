# Praxis

<p align="center">
  <img src="assets/praxis-logo.svg" alt="Praxis" width="620">
</p>

<p align="center">
  <a href="https://github.com/Ganron007/Praxis/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Ganron007/Praxis/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/marketplace/actions/praxis-security-scan"><img src="https://img.shields.io/badge/Marketplace-Praxis%20Security%20Scan-blue" alt="GitHub Marketplace"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A518.0.0-blue.svg" alt="Node.js: >=18.0.0">
  <img src="https://img.shields.io/npm/v/praxis-sec?label=npm" alt="npm version">
  <img src="https://img.shields.io/badge/Status-Public%20Beta-yellow.svg" alt="Status: Public Beta">
</p>

**Praxis scans AI applications and codebases, helps you review fixes, and verifies the changes.** Its 28 built-in scanners cover LLM integrations, agents, MCP servers, RAG pipelines, model files, secrets, and common code vulnerabilities. Static analysis runs locally; optional LLM analysis and live probes extend the workflow.

> [!IMPORTANT]
> For a local static scan, run `praxis scan . --no-ai --no-deps`.
> Default scans audit dependencies over the network and may classify findings with a configured LLM provider.
> Deep analysis, LLM fixes, feed updates, credential verification, Git clones, and live probes can contact external services.
> Review provider configuration and proposed changes before using these features on sensitive projects.

## Install

```bash
npm install -g praxis-sec
praxis --version
```

Requires Node.js 18 or newer. The npm package is **`praxis-sec`**; it installs the **`praxis`** command. Static scanning needs no account or API key. LLM features require a configured cloud or local provider.

GitHub releases and npm publication are separate. The [2.2.0 release notes](docs/RELEASE-2.2.0.md) describe this release; the npm badge shows the version currently published to npm. To use a GitHub release before npm publication, install its attached package tarball, or check out the tag and run `npm ci` followed by `node cli/bin/praxis.js --version`.

## Quick start

```bash
praxis scan . --no-ai --no-deps # local static audit
praxis scan .                  # full audit, including dependency CVEs
praxis scan ci . --fail-on high # fail on high/critical findings or an incomplete scan
praxis fix .                   # interactive LLM-guided fixes
praxis scan ai . --no-ai     # AI/LLM/ML & agentic risk assessment pack
praxis agents audit .          # agent configuration audit
praxis web                     # local web UI
praxis rules list              # rule inventory
praxis intel update            # refresh threat feeds over the network
```

Scan roots must be directories. Use `praxis --help` and each command's `--help` for available options. Running `praxis` without arguments on a terminal opens the interactive REPL.

## What it does

| Capability | Coverage |
| --- | --- |
| AI and agent scanning | Prompt injection, MCP tool abuse, agent memory, model deserialization, RAG, telemetry, agent configuration, and infrastructure inventory |
| Code analysis | Patterns, Acorn ESTree JS/TS and custom Python parsing, lexical scope tracking, cross-file and MCP tool-handler taint analysis, and guardrail detection |
| Fix workflow | Proposed diffs, approval, atomic writes, available project checks, complete re-scans, failed-fix rollback, and an undo ledger |
| Live testing | `praxis agents mcp <target> --test-live` for MCP server manifest/fuzzing checks (runtime pentesting lives in RedStrike) |
| Threat intelligence | Cached advisory and exploit data, a bundled AI threatpack with Ed25519-signed remote overlays (fail-closed), and optional keyed providers |
| Standards mapping | OWASP LLM/ML/Agentic, MITRE ATLAS, NIST AI 600-1, AVID, EU AI Act, ISO 42001, and Google SAIF references, with honest 3-state coverage (`flagged` / `clear` / `not_statically_assessable`) — untestable controls are never shown as passing |
| Reports | JSON, SARIF, HTML, Markdown, CSV, and print-rendered PDF |
| CI integration | Severity/score gates with optional evidence-tier (`--min-tier`) filtering, baseline and net-new PR comparison, SARIF upload, PR summaries, and inline autofix suggestions |
| Portable rules | Pattern exports with a manifest describing features that cannot be represented as Semgrep rules |

<p align="center">
  <img src="assets/praxis-architecture.svg" alt="Praxis architecture" width="100%">
</p>

Measured on public benchmarks at 2.2.0: OWASP BenchmarkPython precision 89.3%, recall 68.1% (FPR 4.8%, Youden J 63.4, off-category 62); CyberSecEval prompt-injection recall 33.1% at 0% benign false-positive rate over 119 controls; scoped BenchProctor (7 targets, naming precision 1.0) and a 56-case paired AI ground-truth corpus (precision/recall 100%) guard the LLM surface. See the [2.2.0 release notes](docs/RELEASE-2.2.0.md#measured-impact) for the full record.

## Commands

```text
praxis scan       full · git · secrets · changed · env · ai · standard · ci
praxis fix        interactive · quick · from-report · rotate · undo · env-template
praxis agents     audit · skill · mcp · bom · serve
praxis intel      update · deps · advisories
praxis report     team · legal · checklist · sbom · benchmark
praxis project    init · doctor · hooks · guard · watch · baseline · memory · playbook · plugins · policy
praxis rules      list · export · import
praxis web        local scan UI
praxis vibe       emoji-graded security score (A–F)
praxis score      numeric 0–100 score
praxis hooks      install | remove | status for Claude Code hooks
```

`praxis scan ai <directory>` runs the full 28-agent static AI/LLM/ML and supporting code risk assessment pack (the deprecated `praxis redteam` endpoint prober was removed in v2.0.0; use RedStrike for active runtime red-teaming).

## Scan status and interpretation

Full-scan JSON exposes `scanComplete`, `scanErrors`, and `dependencyAudit`. An incomplete scan exits unsuccessfully and cannot verify a fix. A deliberately skipped dependency audit is reported as `skipped`; it provides no dependency assurance.

A normal full scan can exit successfully while reporting findings. Use `scan ci` or `--fail-below` to enforce a gate. `scan ai` additionally exits non-zero when its score is below 75 or the scan is incomplete. A score summarizes detected findings; it does not establish that a project is secure or compliant. Review evidence, false positives, exclusions, and enabled checks.

LLM classifications and `--deep` verdicts are **advisory by default**: findings an LLM judges likely false positives are annotated (`aiAdvisory: 'likely_false_positive'`) and retained in the score and SARIF rather than deleted (matching `scan ci`). Pass `--apply-ai-fp` to explicitly suppress them instead; `--keep-ai-fp` retains them without annotation. Findings discovered by `--review`/`--swarm` in the same run are never re-judged by the classifier.

Every finding also carries an `evidenceTier` (`proven` / `heuristic` / `advisory`) in JSON and SARIF describing how it was established — AST/dataflow-confirmed and structural checks are `proven`, pattern matches are `heuristic`, and LLM review/swarm judgments are `advisory`. Scoring weights tiers alongside confidence, and `scan ci --min-tier proven` can gate only on proven findings.

## LLM configuration

Praxis loads a local `.env` automatically. **Every** LLM feature — finding classification, `--deep`, `--review`, `--swarm`, `watch --stateful`, and LLM-guided `fix` — uses whichever provider your configuration selects, with **zero hardcoded vendors**: no mode defaults to DeepSeek, Kimi/Moonshot, or any specific model. Precedence is explicit CLI flags (`--provider` / `--local` / `--base-url` / `--model`), then `PRAXIS_LLM_PROVIDER`, then any configured provider key, then `OPENAI_BASE_URL` alone for keyless local OpenAI-compatible servers. `--no-ai` disables classification.

```dotenv
OPENAI_API_KEY=replace-with-your-key
OPENAI_BASE_URL=https://your-gateway.example/v1/chat/completions
PRAXIS_LLM_PROVIDER=openai
PRAXIS_LLM_MODEL=your-model
PRAXIS_LLM_REASONING=high
OLLAMA_HOST=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2:1b
```

See [the environment template](.env.example) and [provider configuration](docs/USAGE.md#environment-variables). Keep real credentials out of version control. Check configuration with `praxis project doctor`.

## GitHub Action

The Action runs the code selected by its Git ref, independently of the npm latest version.

```yaml
name: Security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
  pull-requests: write
jobs:
  praxis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Ganron007/Praxis@v2.2.0
        with:
          threshold: '80'
          net-new: 'true'
          fail-on-new: 'high'
          always-fail-on: 'critical'
          min-tier: 'proven'
          sarif: 'true'
          comment: 'true'
```

On pull requests, `net-new` compares the base and head scans. Existing findings are excluded from the introduced-finding gate, but `always-fail-on` and scan failures still fail the job. On other events, the regular gate applies. SARIF and PR comments need their respective write permissions; repository settings and fork PR restrictions can limit them. Disable either integration if those permissions are unavailable.

Pin a release tag or commit for reproducibility. The floating `v2` tag tracks the maintained 2.x release line (`v1` remains pinned at 1.6.0 for 1.x consumers). See [CI integration](docs/USAGE.md#cicd-integration) for inputs, outputs, and plain CLI examples.

## Portable rules

```bash
praxis rules list
praxis rules export -o ./rules
semgrep --config ./rules/praxis-rules.yaml .
praxis rules import ./rules/praxis-rules.json --write-plugin .praxis/agents
```

The export manifest identifies pattern rules and explains limitations for AST/taint dataflow, probe signatures, entropy checks, and LLM analysis. Imported plugins are executable code; enable them only after review. See [custom plugins](docs/USAGE.md#custom-plugins).

## Documentation

- [Usage guide](docs/USAGE.md): commands, options, configuration, and reports
- [2.2.0 release notes](docs/RELEASE-2.2.0.md): large-repo completeness, unified taint engine, evidence tiers & rebalanced scoring, provider-agnostic LLM modes, and dual benchmarks — see **Behavior Changes** for the scoring recalibration
- [Release procedure](docs/RELEASING.md): versioning, gates, tags, and npm handoff
- [Threat intelligence](docs/THREAT_INTEL.md): sources, caching, and freshness
- [Third-party notices](docs/THIRD_PARTY_NOTICES.md): vendored data attribution
- [Claude Code plugin](claude-code-plugin/README.md) and [VS Code extension](vscode-extension/README.md)
- [Contributing](.github/CONTRIBUTING.md) and [security reporting](.github/SECURITY.md)

## Scope and limitations

Praxis combines static heuristics, intra- and cross-file taint analysis (including MCP tool-handler flows), optional LLM judgments, and live probes. Findings need review; a completed scan can miss vulnerabilities and can report false positives. Standards tags provide control references and evidence, not compliance certification — controls with no deterministic static producer are reported as `not_statically_assessable`, never as passing. LLM verdicts are advisory by default (annotate, never silently delete; `--apply-ai-fp` opts into suppression), and verification depends on the available checks in the target project.

## License

MIT. See [LICENSE](LICENSE) and [third-party notices](docs/THIRD_PARTY_NOTICES.md).

## Acknowledgments

BenchProctor ([TheAuditorTool/BenchProctor](https://github.com/TheAuditorTool/BenchProctor), Apache-2.0) provides an open, balanced 50/50 ground-truth SAST corpus scored by Scorer 2.0 — judging flows by sink statement, MITRE CWE View 1000 families, realistic JS/TS route mounting, and anti-shortcut safe decoys.
Praxis evaluates a scoped standalone slice of it (`python/{flask,fastapi,django}`, `javascript/{express,koa}`, `typescript/{express_ts,nestjs}`, filtered via `--categories` to Praxis's supported SAST CWEs) to stress-test its JS/TS and Python taint/SARIF engine alongside Praxis's own AI/LLM/RAG/MCP ground-truth suite; BenchProctor is used externally for evaluation and is not vendored in this package.
