# ADR 0001: Local-first, deterministic secret and PII guardrail

**Status:** Proposed | **Date:** 2026-12-24

## Context and Problem Statement

AI coding agents send source code, logs and comments to a remote model, and secrets and personal data go with them. We need a guardrail that runs locally, gives the same result for the same input, does not hard-block developers, and does not corrupt streamed responses, this idea came when i was doing my internship at motorola, and one of my other co-intern my mistake for getting or understanding something, pasted something with secret, which caused our ongoing project key leak and hack later. 

## Measured Findings (Phase 1 spikes)

Measured on one Windows 11 machine with Python 3.14, on small hand-written samples. These guide the design; they are not accuracy benchmarks.

**Presidio with each spaCy model**

| | `en_core_web_sm` | `en_core_web_lg` |
|---|---|---|
| Load time (excludes ~2.5 s of imports) | 316–541 ms | 1038–1183 ms |
| RAM added / process total | +129 MB / ~161 MB | +705 MB / ~736 MB |
| Average inference per call | 5.1–5.5 ms (one run: 8.8 ms) | 5.4–5.5 ms |
| Flagged `Math.ma` and `service.py` as URLs | Yes | Yes |
| Missed `admin@prod.internal` | Yes | Yes |
| Other false positives | `// TODO` (PERSON), `Contact` (LOCATION) | `auth` (ORGANIZATION) |
| Found the name in `call Priya if prod fails` | **No** | Yes |

**Shannon entropy (bits per character)**

| Secret | Entropy | Harmless look-alike | Entropy |
|---|---|---|---|
| `aws_key` | 3.684 | `trap_git_sha` | 3.825 |
| `custom_pass` | 4.000 (maximum for 16 characters) | `trap_url_path` | 4.257 |

No single threshold works: one low enough to catch either secret also flags at least one look-alike.

**Tree-sitter**

- Parse and walk took under 0.5 ms in most runs, with one Python run at 0.96 ms.
- Language pack 2.2.0 needs `tree_sitter.Parser(get_language(name))`.
- Offsets are UTF-8 bytes. They must be converted to characters or they drift on non-ASCII text.
- String ranges include the quotes, so masking must keep them to leave valid syntax.
- Grammars download on first use, so they must be fetched at install time for offline use.

## Decisions

1. **Hexagonal architecture.** `src/core/` holds all logic and imports nothing from FastAPI, Anthropic or the CLI. `src/adapters/` connects it to each tool.
2. **Deterministic hot path with a canary tripwire.** No second LLM screens requests. *Building Effective Agents* [1] advises the simplest workable solution, though it also describes LLM screening as a valid pattern; we decline it for latency and repeatability. In [2], every defense that relied on the model to protect itself eventually broke, while output filtering in application code held. That study covers prompt injection, so it supports the principle, not our detection accuracy. Anthropic's enterprise guide [4] also pairs probabilistic checks with fixed, deterministic limits, and [5] uses honeytokens to stop an agent immediately, which is the model for our canary.
3. **Layered, syntax-aware detection.**
   - **Scoping:** tree-sitter extracts strings, comments and `parent_var`, then converts offsets to characters at once. Stack traces and prose are handled as plain text. Redaction keeps the quotes.
   - **Stage 0, canary:** a configured honeytoken raises `CanaryTripError` and stops the request. This is the only deliberate block.
   - **Layer 1, compiled regex:** vendor keys (`AKIA`, `sk-ant-`, `sk_test_`), JWTs, database URIs with credentials, emails (including `.internal`, `.local`, `.corp`), and usernames in `/Users/<name>/` and `/home/<name>/`.
   - **Layer 2, allowlist then entropy:** skip UUIDs, `http(s)://` URLs, file paths and strings with whitespace. Skip 40-character hex Git SHAs only when `parent_var` is not sensitive. Then flag a string that meets any matching row:

     | `parent_var` | Length | Entropy | Character classes |
     |---|---|---|---|
     | Sensitive (`pass`, `pwd`, `secret`, `token`, `key`, `auth`, `cred`): mixed-character passwords | ≥ 8 | ≥ 3.5 | ≥ 3 |
     | Sensitive: hex and alphanumeric secrets | ≥ 16 | ≥ 3.5 | ≥ 2 |
     | Neutral | ≥ 20 | ≥ 4.3 | ≥ 3 |

     The 16-character minimum avoids short two-class false positives such as `service12345`.

   - **Layer 3, tuned Presidio:** `en_core_web_sm` by default, with the model name configurable, limited to `PERSON` (score ≥ 0.6) and `PHONE_NUMBER` (score ≥ 0.4). Comment prefixes (`#`, `//`) are stripped and code markers (`TODO`, `FIXME`, `NOTE`, `HACK`, `XXX`, `BUG`, `WARN`) allowlisted. In PRvL [3], a small NER model matched LLMs on in-domain recall but over-masked, and LLMs took about 1.5 s or more per 150 tokens. PRvL did not test Presidio or spaCy.
   - **Overlaps:** higher-priority layers take precedence (`CANARY` over `REGEX` over `ENTROPY` over `PRESIDIO`), and overlapping lower-priority spans are discarded.
4. **In-memory vault and streaming restorer.** `<TYPE_#>` placeholders map to real values in RAM only. A tail buffer holds back a possible partial placeholder until the next SSE chunk, so split tokens restore without corrupting markdown or code. Only strict placeholders (`<[A-Z_]+_[0-9]+>`) are restored, and text is held only while it could still become one, so JSX tags (`<Button>`) and TypeScript generics (`Array<string>`) flush as soon as they stop matching.
5. **Three-arm evaluation.** On a dev split and a held-out split, measure each detection layer's contribution, and compare answer quality for unmasked, masked, and masked with the `masked-code-debug` skill.

## Alternatives Considered

| Area | Option | Verdict |
|---|---|---|
| PII | **Presidio + `en_core_web_sm`** | Chosen: about 575 MB less RAM than `lg` |
| PII | Raw spaCy | Rejected: no built-in phone recognizer or scoring |
| PII | GLiNER-PII | v2 option behind the detector interface; expected to be heavier on CPU (PyTorch), not measured |
| PII | Cloud DLP | Rejected: data leaves the machine |
| Secrets | **Contextual entropy + character classes** | Chosen: no dependencies |
| Secrets | Betterleaks BPE token efficiency (`cl100k_base`) | First v2 upgrade if evals show entropy noise; not measured |
| Secrets | Live verification (TruffleHog style) | Rejected: needs network calls in the hot path |

## Known v1 Trade-offs and Limitations

- **Names:** `sm` misses some that `lg` finds, such as the single-token "Priya" above. This is a tracked Step 6 eval item; the model name is configurable if `sm` falls short.
- **Phones:** Presidio scores a number 0.4 without a nearby context word and 0.75 with one. The 0.4 threshold keeps numbers such as the one in `Contact Priya Sharma at 415-555-0132`, but may add false positives on other digit strings; not measured.
- **Hex secrets:** random hex often falls below 3.5 bits. In a simulation of 20,000 random strings per length, the sensitive two-class rule missed about 90% at 16 characters, 55% at 24, 19% at 32 and 5% at 40. In a neutral variable, hex is never flagged by Layer 2.
- **URLs:** skipping `http(s)://` also skips credentials embedded in them.
- **Start-up:** a new process needs about 3 s before Layer 3 is ready, which affects CLI and hook use.
- **No audit log:** state is lost on exit, so there is no SIEM or compliance trail.
- **No inbound prompt-injection scanning.**
- **Languages:** Python, JavaScript and TypeScript first; `.env`, YAML and JSON later. TypeScript is not yet tested.
- **Hidden secrets:** base64, obfuscated or split secrets are out of scope for Layers 1–3.

## References

1. Anthropic, [*Building Effective Agents*](https://www.anthropic.com/research/building-effective-agents), Dec 2024.
2. Deep et al., [*Evaluation of Prompt Injection Defenses in Large Language Models*](https://arxiv.org/abs/2604.23887), Apr 2026 (abstract only).
3. Garza et al., [*PRvL: Quantifying the Capabilities and Risks of Large Language Models for PII Redaction*](https://arxiv.org/abs/2508.05545), Aug 2025.
4. Anthropic, [*The enterprise guide to securing coding agents*](https://claude.com/resources/articles/enterprise-guide-to-securing-coding-agents), Nov 2026.
5. Anthropic Frontier Red Team, [*Containing AI agents with honeytokens*](https://www.anthropic.com/research/honeytokens), Dec 2026.



```mermaid
flowchart LR
    subgraph Laptop["💻 Your Laptop (100% Offline)"]
        direction TB
        Dev["🧑🏽‍💻 Developer / Agent"] -->|"Raw code + secrets"| Brain["🛡️ SafePrompt Core"]
        Brain -->|"Save real values"| Vault[("🔐 RAM Vault")]
        Restorer["🪄 Restorer"] -->|"Fixed code + real secrets"| Dev
        Vault -.->|"Look up values"| Restorer
    end

    subgraph Cloud["☁️ External Cloud"]
        Claude["🤖 Claude API"]
    end

    Brain -->|"Safe placeholders ONLY"| Claude
    Claude -->|"Fix using placeholders"| Restorer

    click Brain href "[https://github.com/YOUR_USER/YOUR_REPO/blob/main/src/core/models.py](https://github.com/YOUR_USER/YOUR_REPO/blob/main/src/core/models.py)" "Open core models" _blank
```