# Praxis 2.0.0

> **DRAFT — prepared ahead of the v2.0.0 Release Routine.** Version bump,
> tag, and publication happen in that routine after the live E2E gate.
> This document records the breaking surface cleanup (`CORE-10`) and the
> migration path; measured numbers and full scope notes are completed at
> release time.

`CORE-10` executes the long-scheduled removal of the deprecated red-team
compatibility surface. Praxis is a static AI/LLM/ML security scanner; live
runtime red-teaming/pentesting belongs to **RedStrike**, and the deprecated
endpoint prober that blurred that boundary is gone.

## Breaking Changes

- **`praxis redteam <endpoint>` removed.** The deprecated dynamic endpoint
  prober (and its `LLMRedTeamEngine.probeEndpoint` +
  `DYNAMIC_REDTEAM_PROBES` engine) has been deleted. Invoking it now fails
  with a clean `error: unknown command 'redteam'` (exit 1, no stack trace).
- **`praxis scan redteam` alias removed.** `praxis scan ai` is the sole
  canonical static AI/LLM/ML & agentic risk-assessment command. The old
  spelling fails with `error: unknown command 'scan redteam'` plus a
  pointer to `scan ai` (a hidden error stub prevents the default `full`
  subcommand from silently swallowing it as a path).
- **`praxis red-team` legacy alias removed** (was an alias of `scan ai`).
- **SDK export `LLMRedTeam` removed.** Use `LLMIntegrationScanner` (the
  static scanner that carries the 28-agent pack).

Unchanged, deliberately: `praxis agents audit --red-team` (agent-config
self-test simulation — a distinct, active feature), the
`LLMIntegrationScanner` agent and all `scan ai` flags/coverage, and every
other command. No scanner behavior changes: this major release is surface
cleanup only, so detection benchmarks are expected bit-identical to 1.6.0
(verified at release time).

## Migration Guide

| Before (deprecated) | After (v2.0.0) |
| --- | --- |
| `praxis scan redteam <path>` | `praxis scan ai <path>` |
| `praxis red-team <path>` | `praxis scan ai <path>` |
| `praxis redteam <endpoint>` (live probing) | **RedStrike** (active runtime red-teaming & exploitation) |
| `import { LLMRedTeam }` (SDK) | `import { LLMIntegrationScanner }` |

Scripts and CI jobs invoking the removed spellings will now fail fast with
an unknown-command error — update them to `praxis scan ai` (static
assessment) before upgrading. If you were relying on the endpoint prober
for live checks, move that coverage to RedStrike; Praxis remains the
static find→fix→verify loop.
