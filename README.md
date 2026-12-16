# Praxis

<p align="center"><img src="assets/praxis-logo.svg" alt="Praxis" width="620"></p>

<p align="center">
  <a href="https://github.com/Ganron007/Praxis/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Ganron007/Praxis/ci.yml?label=CI" alt="CI"></a> <a href="https://github.com/marketplace/actions/praxis-security-scan"><img src="https://img.shields.io/badge/Marketplace-Praxis%20Security%20Scan-blue" alt="GitHub Marketplace"></a> <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A518.0.0-blue.svg" alt="Node.js: >=18.0.0"> <img src="https://img.shields.io/npm/v/praxis-sec?label=npm" alt="npm version"> <img src="https://img.shields.io/badge/Status-Public%20Beta-yellow.svg" alt="Status: Public Beta">
</p>

**Praxis scans AI applications and codebases, helps you review fixes, and verifies the changes.** Its 28 built-in scanners cover LLM integrations, agents, MCP servers, RAG, model files, secrets, and supporting SAST. Static analysis runs locally; optional LLM analysis and live probes extend the workflow.

> [!IMPORTANT]
> For a local static scan, run `praxis scan . --no-ai --no-deps`. Default scans audit dependencies over the network and may classify findings with your LLM provider. Deep analysis, LLM fixes, feed updates, credential checks, Git clones, and live probes contact external services — review config and proposed changes first on sensitive projects.

## Install

```bash
npm install -g praxis-sec
praxis --version
```

Requires Node.js 18 or newer. The npm package is **`praxis-sec`**; it installs the **`praxis`** command. Static scanning needs no account or API key. LLM features require a configured cloud or local provider.

GitHub releases and npm publication are separate: the [2.3.0 release notes](docs/RELEASE-2.3.0.md) describe the current GitHub release, while the npm badge shows the published npm version. To use a GitHub release before npm publication, install its attached tarball — or check out the tag and run `npm ci` plus `node cli/bin/praxis.js --version`.

## Quick start

```bash
praxis scan . --no-ai --no-deps # local static audit
praxis scan .                  # full audit, including dependency CVEs
praxis scan ci . --fail-on high # fail on high/critical findings or an incomplete scan
praxis fix .                   # interactive LLM-guided fixes
praxis scan ai . --no-ai     # AI/LLM/ML & agentic risk assessment pack
praxis web                     # local web UI (Overview · Findings · Standards · Inventory · Portfolio · Scans)
praxis rules list              # rule inventory
```

Scan roots must be directories. Use `praxis --help` and each command's `--help` for available options. Running `praxis` without arguments on a terminal opens the interactive REPL.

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
praxis vibe|score|hooks  emoji-graded (A–F) / numeric (0–100) score · Claude Code hooks install|remove|status
```

<p align="center"><img src="assets/praxis-architecture.svg" alt="Praxis architecture" width="100%"></p>

Measured on public benchmarks (engine unchanged in 2.3.0; figures recorded at 2.2.0): OWASP BenchmarkPython precision 89.3%, recall 68.1% (FPR 4.8%, Youden J 63.4, off-category 62); CyberSecEval prompt-injection recall 33.1% at 0% benign false-positive rate over 119 controls.

Scoped BenchProctor (7 targets, naming precision 1.0) and a 56-case paired AI ground-truth corpus (precision/recall 100%) guard the LLM surface. See the [2.3.0 release notes](docs/RELEASE-2.3.0.md#measured-impact) for the full record.

## Scope & Trust Model

- **Read-only by default.** Static scans never write to the target. `praxis web` is read-only on loopback by default; fixes need `--enable-fix` on a strict loopback bind, behind preview → single-use nonce → apply with plan/content-hash (TOCTOU) binding. Remote binds require `--allow-remote` + strong `--token`.
- **Interpretation.** Full-scan JSON exposes `scanComplete`, `scanErrors`, and `dependencyAudit`; a skipped dependency audit reports `skipped` and gives no dependency assurance. An incomplete scan exits unsuccessfully and cannot verify a fix.
- **Gates & scores.** A normal full scan can exit successfully while reporting findings — use `scan ci` or `--fail-below` to enforce a gate (`scan ai` also exits non-zero below score 75 or when incomplete). A score summarizes detected findings; it does not establish that a project is secure or compliant.
- **Advisory verdicts.** LLM classifications and `--deep` verdicts are **advisory by default**: likely false positives are annotated (`aiAdvisory: 'likely_false_positive'`, badged `ADVISORY FP`) and retained in score and SARIF; pass `--apply-ai-fp` to suppress them. `--review`/`--swarm` findings are never re-judged by the classifier in the same run.
- **Evidence tiers.** Every finding carries an `evidenceTier` (`proven` / `heuristic` / `advisory`) in JSON, SARIF, and the HTML report (tier badges + tier filter) describing how it was established. Scoring weights tiers alongside confidence; `scan ci --min-tier proven` gates only on proven findings.
- **Standards are references, not certification.** Findings are crosswalked across OWASP LLM/ML/Agentic, MITRE ATLAS, NIST AI 600-1, AVID, EU AI Act, ISO 42001, and Google SAIF with honest 3-state coverage (`flagged` / `clear` / `not_statically_assessable`) — controls with no deterministic producer are never shown as passing.
- **Limitations.** Praxis combines static heuristics, intra- and cross-file taint analysis (including MCP tool-handler flows), optional LLM judgments, and live probes. Findings need review: a completed scan can miss vulnerabilities and can report false positives.

## LLM configuration

Every LLM feature — classification, `--deep`, `--review`, `--swarm`, `watch --stateful`, LLM-guided `fix` — uses your configured provider, with **zero hardcoded vendors**. Precedence: CLI flags (`--provider`/`--local`/`--base-url`/`--model`) > `PRAXIS_LLM_PROVIDER` > real environment keys > your `cwd/.env` > `~/.praxis/.env` (global fallback).

A **scanned target's `.env` is never read for keys** — only your shell, working directory, and global config count. `praxis project doctor` and the web UI show the effective provider, model, endpoint host, and config source (never key material) before any LLM feature fires. `--no-ai` disables classification.

```dotenv
OPENAI_API_KEY=replace-with-your-key
OPENAI_BASE_URL=https://your-gateway.example/v1/chat/completions
PRAXIS_LLM_PROVIDER=openai
PRAXIS_LLM_MODEL=your-model
OLLAMA_HOST=http://127.0.0.1:11434
OLLAMA_MODEL=llama3.2:1b
```

See [the environment template](.env.example) and [provider configuration](docs/USAGE.md#environment-variables). Keep real credentials out of version control.

## GitHub Action

```yaml
name: Security
on: [push, pull_request]
permissions: { contents: read, security-events: write, pull-requests: write }
jobs:
  praxis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Ganron007/Praxis@v2.3.0
        with:
          threshold: '80'
          net-new: 'true'
          fail-on-new: 'high'
          always-fail-on: 'critical'
          min-tier: 'proven'
          sarif: 'true'
          comment: 'true'
```

The Action runs the code selected by its Git ref, independently of the npm latest version. On pull requests, `net-new` compares base and head scans: existing findings are excluded from the introduced-finding gate, but `always-fail-on` and scan failures still fail the job; on other events the regular gate applies.

SARIF and PR comments need their respective write permissions, which repository settings and fork PR restrictions can limit — disable either integration if unavailable. Pin a release tag or commit for reproducibility; floating `v2` tracks the maintained 2.x line (`v1` stays pinned at 1.6.0). See [CI integration](docs/USAGE.md#cicd-integration).

## Portable rules

```bash
praxis rules list
praxis rules export -o ./rules
semgrep --config ./rules/praxis-rules.yaml .
praxis rules import ./rules/praxis-rules.json --write-plugin .praxis/agents
```

The export manifest identifies pattern rules and explains limitations for AST/taint dataflow, probe signatures, entropy checks, and LLM analysis. Imported plugins are executable code; enable them only after review. See [custom plugins](docs/USAGE.md#custom-plugins).

## Documentation

- [Usage guide](docs/USAGE.md): commands, options, configuration, and reports · [Release procedure](docs/RELEASING.md): versioning and gates
- [2.3.0 release notes](docs/RELEASE-2.3.0.md): modular Web UI, safe global LLM config, HTML tier parity (see **Behavior Changes**)
- [Threat intelligence](docs/THREAT_INTEL.md) and [third-party notices](docs/THIRD_PARTY_NOTICES.md) · [Claude Code plugin](claude-code-plugin/README.md) and [VS Code extension](vscode-extension/README.md)
- [Contributing](.github/CONTRIBUTING.md) and [security reporting](.github/SECURITY.md) · License: MIT ([LICENSE](LICENSE))

## Acknowledgments

- **Ground-truth SAST benchmark:** [BenchProctor](https://github.com/TheAuditorTool/BenchProctor) (Apache-2.0, release `2026.12.01`, Scorer 2.0) — an open, balanced 50/50 corpus that judges flows by sink statement, MITRE CWE View 1000 families, realistic JS/TS route mounting, and anti-shortcut safe decoys.
- **How Praxis uses it:** Praxis evaluates a scoped standalone slice (`python/{flask,fastapi,django}`, `javascript/{express,koa}`, `typescript/{express_ts,nestjs}`, filtered via `--categories` to supported SAST CWEs) externally (not vendored) to stress-test its JS/TS and Python taint/SARIF engine alongside Praxis's own AI/LLM/RAG/MCP ground-truth suite.
