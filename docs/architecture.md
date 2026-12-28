# SafePrompt AI Architecture

This document describes the intended v1 system and is updated as the code changes. The core engine in `src/core/` and the adapters in `src/adapters/` are implemented; the evals are not. The reasoning behind each decision is in the [ADRs](#decision-records).

## Trust boundary

Raw code stays on the laptop. Only masked text is meant to reach the cloud LLM, and real values are restored locally.

![Trust boundary: laptop vs. cloud LLM](assets/safeprompt-architecture.png)

## Inside SafePrompt Local

![Engine detail: parse, canary check, detect, mask, restore](assets/safeprompt-engine-detail.png)

1. **Scope:** tree-sitter extracts strings, comments and `parent_var`. Stack traces and prose are handled as plain text.
2. **Canary check:** a configured honeytoken raises `CanaryTripError` and stops the request.
3. **Detect:** compiled regex, then keyword assignment or entropy, then tuned Presidio.
4. **Mask:** each detected value becomes a `<TYPE_#>` placeholder, and the mapping is held in RAM.
5. **Restore:** a tail buffer rejoins placeholders split across SSE chunks and puts the real values back. Tool inputs are restored once their JSON is complete.

Where the diagram is simplified, the ADRs take precedence:

- Its timings for the canary check, Layer 1 and Layer 2 have not been measured. Measured parsing and Presidio timings are in ADRs 02 and 03.
- 40-character Git SHAs are skipped only when `parent_var` is neutral.

## Module map

| Module | Responsibility |
|---|---|
| **`src/core/`** | **Engine; no FastAPI, Anthropic or CLI imports** |
| `models.py` | Typed contracts, `CanaryTripError`, offset helpers |
| `parser.py` | Tree-sitter scoping and plain-text fallback |
| `detector.py` | Canary check, Layers 1–3, overlap handling |
| `vault.py` | Placeholder assignment and in-memory mapping |
| `restorer.py` | Streaming tail buffer and restoration |
| **`src/adapters/`** | **Integrations; each one calls the core** |
| `anthropic_proxy.py` | Local Anthropic HTTP/SSE proxy, with a mock mode |
| `claude_hook.py` | Claude Code `UserPromptSubmit` and `PreToolUse` hook |
| `cli.py` | `safeprompt scan` and `safeprompt redact` |
| `scanning.py` | Shared helpers; unwraps code fences and line-numbered files before calling the core |

## Provider scope

v1 covers the Anthropic HTTP/SSE proxy and the Claude Code `UserPromptSubmit` and `PreToolUse` hook. OpenAI, Gemini and other tools can be added as thin adapters under `src/adapters/` without changing `src/core/`.

## Evaluation plan

No evaluation has been run yet. The plan uses a dev split for tuning and a held-out split for final results.

| Arm | Input to the model |
|---|---|
| 1 | Unmasked code |
| 2 | Masked code |
| 3 | Masked code with the `masked-code-debug` skill |

Comparing the arms shows how masking affects answer quality and whether the skill recovers any loss. Separately, an ablation measures what each detection layer contributes.

## Decision records

| Document | Covers |
|---|---|
| [ADR 01](adr/01-local-deterministic-boundary.md) | Hexagonal architecture, deterministic hot path, canary, provider scope |
| [ADR 02](adr/02-code-scoping-and-secret-layers.md) | Tree-sitter scoping, regex, allowlist and entropy, overlaps |
| [ADR 03](adr/03-local-pii-detection-presidio.md) | Presidio configuration and spaCy model choice |
| [ADR 04](adr/04-ram-vault-and-sse-restorer.md) | In-memory vault and streaming restoration |
| [Phase 1 PII notes](phase-1-pii-notes.md) | Presidio and spaCy background; measured results are in ADRs 02 and 03 |
