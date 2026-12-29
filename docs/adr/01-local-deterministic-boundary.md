# ADR 01: Local deterministic boundary

[README](../../README.md) · [Architecture](../architecture.md)

- **Status:** Accepted
- **Date:** 2026-12-29
- **Decider:** Author (solo project)

## Context

AI coding agents send source code, logs and comments to a remote model, and any secrets or personal data in them go too. The guardrail must:

- run locally
- give the same result for the same input
- avoid hard-blocking developers in normal use
- leave streamed responses intact

## Decision

1. **Hexagonal architecture.** `src/core/` holds all logic and imports nothing from FastAPI, Anthropic or the CLI. `src/adapters/` connects it to each tool.
2. **Deterministic hot path.** No second LLM screens requests.
   - *Building Effective Agents* [3] advises the simplest workable solution. It also describes LLM screening as a valid pattern; we decline it for latency and repeatability. [4] likewise recommends writing code where deterministic rules are enough.
   - In [6], every defense that relied on the model to protect itself eventually broke, while output filtering in application code held. That study covers prompt injection, so it supports the principle, not our detection accuracy.
   - Anthropic's enterprise guide [1] also pairs probabilistic checks with fixed, deterministic limits.
3. **Stage 0 canary tripwire.** A configured honeytoken raises `CanaryTripError` and stops the request before masking. In the proxy, this is the only detection that blocks a request; everything else is masked. It follows [2], which uses honeytokens to stop an agent immediately.
4. **v1 provider scope.** The Anthropic HTTP/SSE proxy and the Claude Code `UserPromptSubmit` and `PreToolUse` hook ship first. The hook does not mask text, so it blocks secrets and emails instead. Other providers and tools are added as adapters.

5. **A small local model for names.** Names have no fixed format, so one layer uses local NER. In [5], a small NER model matched LLMs on in-domain recall but over-masked. [ADR 03](03-local-pii-detection-presidio.md) covers the choice.

## Measured Results

| Question | Headline | Source |
|---|---|---|
| Can entropy alone find secrets? | No: a password scored 4.000 bits, a harmless URL path 4.257 | [ADR 02](02-code-scoping-and-secret-layers.md#context) |
| Is the small spaCy model enough? | It adds 129 MB of RAM instead of 705 MB at a similar speed, but misses some names | [ADR 03](03-local-pii-detection-presidio.md#context) |
| Do three layers beat regex alone? | Held-out recall rose from 0.50 to 1.00; precision fell from 1.00 to 0.84 | [Detection report](../../evals/results/detection_summary.md) |
| Can Claude still fix masked code? | 12/12 tasks, the same as unmasked, in a single run | [Bug-fixing report](../../evals/results/fidelity_summary.md) |

## Alternatives Considered

| Option | Verdict |
|---|---|
| **Deterministic local core with thin adapters** | Chosen |
| Second LLM to screen requests | Rejected: adds latency and is less repeatable |
| Detection logic inside each integration | Rejected: ties the engine to one SDK and duplicates logic per tool |
| Block the request on every detection | Rejected for the proxy: interrupts normal work, and masking is possible there |

## Consequences & Trade-offs

- The core can be tested without a network or an LLM SDK.
- Fixed rules miss what they do not describe; see the [known limitations](../../README.md#known-v1-limitations--deferred-to-v2).
- **No inbound prompt-injection scanning.**
- **No audit or SIEM log in v1.**

## References

1. Anthropic, [*The enterprise guide to securing coding agents*](https://claude.com/resources/articles/enterprise-guide-to-securing-coding-agents), Nov 2026.
2. Anthropic Frontier Red Team, [*Containing AI agents with honeytokens*](https://www.anthropic.com/research/honeytokens), Dec 2026.
3. Anthropic, [*Building Effective Agents*](https://www.anthropic.com/research/building-effective-agents), Dec 2024.
4. Anthropic, [*How Anthropic's engineers turn ideas into AI agents*](https://claude.com/resources/articles/how-anthropics-engineers-turn-ideas-into-ai-agents), Dec 2026.
5. Garza et al., [*PRvL: Quantifying the Capabilities and Risks of Large Language Models for PII Redaction*](https://arxiv.org/abs/2508.05545), Aug 2025.
6. Deep et al., [*Evaluation of Prompt Injection Defenses in Large Language Models*](https://arxiv.org/abs/2604.23887), Apr 2026 (abstract only).
