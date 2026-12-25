# ADR 0001: Local deterministic boundary

**Status:** Proposed | **Date:** 2026-12-25

## Context

AI coding agents send source code, logs and comments to a remote model, and any secrets or personal data in them go too. The guardrail must:

- run locally
- give the same result for the same input
- avoid hard-blocking developers in normal use
- leave streamed responses intact

## Decision

1. **Hexagonal architecture.** `src/core/` holds all logic and imports nothing from FastAPI, Anthropic or the CLI. `src/adapters/` connects it to each tool.
2. **Deterministic hot path.** No second LLM screens requests.
   - *Building Effective Agents* [1] advises the simplest workable solution. It also describes LLM screening as a valid pattern; we decline it for latency and repeatability.
   - In [2], every defense that relied on the model to protect itself eventually broke, while output filtering in application code held. That study covers prompt injection, so it supports the principle, not our detection accuracy.
   - Anthropic's enterprise guide [3] also pairs probabilistic checks with fixed, deterministic limits.
3. **Stage 0 canary tripwire.** A configured honeytoken raises `CanaryTripError` and stops the request before masking. This is the only deliberate hard block. It follows [4], which uses honeytokens to stop an agent immediately.
4. **v1 provider scope.** The Anthropic HTTP/SSE proxy and the Claude Code `PreToolUse` hook ship first. Other providers and tools are added as adapters.

## Alternatives Considered

| Option | Verdict |
|---|---|
| **Deterministic local core with thin adapters** | Chosen |
| Second LLM to screen requests | Rejected: adds latency and is less repeatable |
| Detection logic inside each integration | Rejected: ties the engine to one SDK and duplicates logic per tool |
| Block the request on every detection | Rejected: interrupts normal work; only the canary blocks |

## Consequences & Trade-offs

- The core can be tested without a network or an LLM SDK.
- Fixed rules miss what they do not describe; the known gaps are listed in ADRs 0002 and 0003.
- **No inbound prompt-injection scanning.**
- **No audit or SIEM log in v1.**

## References

- [Phase 1 PII notes](../0002-pii-detection-benchmarks.md)

1. Anthropic, [*Building Effective Agents*](https://www.anthropic.com/research/building-effective-agents), Dec 2024.
2. Deep et al., [*Evaluation of Prompt Injection Defenses in Large Language Models*](https://arxiv.org/abs/2604.23887), Apr 2026 (abstract only).
3. Anthropic, [*The enterprise guide to securing coding agents*](https://claude.com/resources/articles/enterprise-guide-to-securing-coding-agents), Nov 2026.
4. Anthropic Frontier Red Team, [*Containing AI agents with honeytokens*](https://www.anthropic.com/research/honeytokens), Dec 2026.
