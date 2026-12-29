# SafePrompt AI Architecture

[Back to the README](../README.md)

This document describes SafePrompt v1 as implemented: the engine in `src/core/`, the adapters in `src/adapters/` and the evals in `evals/`. To install and run it, see the [README](../README.md#5-minute-quickstart). The reasoning behind each decision is in the [ADRs](#decision-records).

## Trust boundary

Raw code stays on the laptop. The proxy sends only masked text to the cloud LLM and restores the real values locally. Values the detector misses are still sent; see the [known limitations](../README.md#known-v1-limitations--deferred-to-v2).

![Trust boundary: laptop vs. cloud LLM](assets/safeprompt-architecture.png)

## Inside SafePrompt Local

This is the full path of a proxy request. The CLI stops after step 4, and the hook after step 3.

![Engine detail: parse, canary check, detect, mask, restore](assets/safeprompt-engine-detail.png)

1. **Scope:** tree-sitter extracts strings, comments and `parent_var`. Stack traces and prose are handled as plain text.
2. **Canary check:** a configured honeytoken raises `CanaryTripError` and stops the request.
3. **Detect:** compiled regex, then keyword assignment or entropy, then tuned Presidio.
4. **Mask:** each detected value becomes a `<TYPE_#>` placeholder, and the mapping is held in RAM.
5. **Restore:** a tail buffer rejoins placeholders split across SSE chunks and puts the real values back. Tool inputs are restored once their JSON is complete.

Where the diagram is simplified, the ADRs take precedence:

- It shortens the adapter file names: they are `anthropic_proxy.py` and `claude_hook.py`.
- Layer 3 also scans plain text such as logs, not only comments.
- Its timings apply only to short inputs, and the canary check has not been timed separately. See the measured [speed by input size](../evals/results/detection_summary.md#speed-by-input-size).
- Overlaps are not always won by the earlier layer: a wider span that encloses another is kept. See [overlaps](adr/02-code-scoping-and-secret-layers.md#overlaps).
- 40-character Git SHAs are skipped only when `parent_var` is neutral.

## Module map

To follow the code, start with `scan_text()` in `scanning.py`, then read `parser.py`, `detector.py`, `vault.py` and `restorer.py`.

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
| **`evals/`** | **Synthetic datasets, eval scripts and results** |
| **`skills/masked-code-debug/`** | **Optional Agent Skill that teaches Claude to handle tags** |

## Proxy request lifecycle

1. The proxy creates a new vault for each request.
2. It scans `system`, message text, tool results and tool inputs, and replaces what it finds. Image, document and thinking blocks are forwarded unchanged, but their text is still checked for canaries.
3. It adds the tag hint and sends the masked request.
4. It restores the answer from the vault: at once for a normal response, piece by piece for a stream.
5. It clears the vault when the response ends, fails or is cancelled.

If something goes wrong before step 3, nothing is sent:

| Case | Response |
|---|---|
| Canary found | HTTP 403 |
| Scan failed | HTTP 500 |
| Body is not a JSON object | HTTP 400 |

By default, tool inputs are restored too, so local commands get the real values. `--no-restore-tool-inputs` leaves the tags in.

### Tag hint

Without help, the model may describe the tag instead of the hidden value. The proxy therefore adds a fixed note as the last part of `system`: a new text block without `cache_control` when `system` is a list, otherwise plain text.

The note is sent with every request, even without secrets. Adding it later would change the prefix used for caching and the check on thinking blocks. `--no-tag-hint` turns it off.

## Hook behavior

The hook checks `UserPromptSubmit` and `PreToolUse` events. It cannot mask text, so it exits with code 2 to block it.

- **Blocks:** canaries, keys, passwords, tokens and emails.
- **Allows:** usernames, names and phone numbers. It does not load Presidio, which keeps it fast.
- **Fails closed:** invalid input or a scan error also exits with code 2.
- **Cannot start:** Claude Code then continues by default. The `onFailure` setting in the [Quickstart](../README.md#c-set-up-the-claude-code-hook) blocks instead.

Messages name only the field, type, count and layer, never the value.

## Evaluation design

The dev split is for tuning and the held-out split for final results; no tuning has been done on either. The detection eval compares the layers, and the live eval compares unmasked code, masked code, and masked code with the skill. The scripts are in `evals/`, and the results are in the [README](../README.md#measured-evaluation-results).

## Decision records

| Document | Covers |
|---|---|
| [ADR 01](adr/01-local-deterministic-boundary.md) | Hexagonal architecture, deterministic hot path, canary, provider scope |
| [ADR 02](adr/02-code-scoping-and-secret-layers.md) | Tree-sitter scoping, regex, keyword and entropy rules, overlaps |
| [ADR 03](adr/03-local-pii-detection-presidio.md) | Presidio configuration and spaCy model choice |
| [ADR 04](adr/04-ram-vault-and-sse-restorer.md) | In-memory vault and streaming restoration |
