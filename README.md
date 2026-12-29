# SafePrompt AI

SafePrompt AI is a local-first secret and PII boundary for AI coding agents.
It is designed to replace secrets and personal data with typed placeholders such as `<AWS_KEY_1>` before a request leaves your machine, then restore the real values in the response.
Detection is deterministic and runs locally: no second LLM screens your code.

![SafePrompt trust boundary: laptop vs. cloud LLM](docs/assets/safeprompt-architecture.png)

> *Note: SafePrompt's detection and masking engine (`src/core/`) has zero LLM SDK imports. v1 ships with the local Anthropic proxy and Claude Code hook first; OpenAI/ChatGPT, Gemini, or other coding tools plug in as thin adapters under `src/adapters/` without touching the core.*

## v1 Scope (Threat Model & Non-Goals)

SafePrompt's v1 goal is **not** to catch every possible secret on Earth. It is to **stop real hardcoded credentials, auth tokens, and PII from leaving a developer's machine in code or logs, without breaking code syntax or blinding the AI.**

| Category | IN Scope (v1 — Must Catch) | OUT of Scope (v1 — Deliberately Deferred) |
| :--- | :--- | :--- |
| **Tripwires** | Configured canary/honeytoken strings (`CANARY` — hard-blocked in the core via `CanaryTripError`; the proxy answers HTTP 403 and sends nothing). | Dynamic canary rotation or alerting backends. |
| **Structured Keys & Tokens** | Vendor API keys (`AWS_KEY`, `ANTHROPIC_KEY`, `STRIPE_KEY`), `JWT`s, and the password in a database URI (`DB_PASSWORD`). The username, host, port and database name stay visible, so the AI can still give a usable command. | Exhaustive 100+ vendor regex catalogs (GitHub, Slack, GCP, etc.). |
| **Passwords & Generic Secrets** | Inside quoted strings in source code, and quoted assignments in prose and logs such as `Fix this: DB_PASS = "..."`: non-placeholder values assigned to sensitive variables (`DB_PASS`, `API_SECRET`, `PGPASSWORD`, `dbpass`, `API_KEYS`, etc.), bcrypt hashes (`$2b$12$...`), bare `Bearer`/`Basic`/`Token <secret>` strings, and high-entropy random strings (20+ chars) in neutral variables. In quoted strings, comments and plain-text logs: `Authorization: Bearer`/`Basic`/`Token <secret>` headers. | Unquoted passwords, bcrypt hashes and random strings in comments or plain-text logs, runtime-concatenated secrets (`"AK" + "IA..."`), encrypted/base64-obfuscated blobs, or secrets split across files. |
| **PII & Local Identity** | Emails (including `.internal`, `.local`, `.corp`), OS usernames in file paths (`/Users/`, `/home/`, `C:\Users\`), and `PERSON`/`PHONE` inside comments and plain-text logs. | `PERSON`/`PHONE` inside quoted code strings or docstrings (intentionally skipped to reduce noise and latency). |
| **Input Formats** | Python, JavaScript, and TypeScript source code + plain-text logs/stack traces. The proxy and hook also read code inside Markdown fences and Claude Code's line-numbered file output. | Full AST parsing for `.env`, YAML, JSON, or TOML configs (format-matched keys like `AKIA...` still trigger regex in plain text; unquoted `DB_PASS=...` does not). |

`PERSON`/`PHONE` detection is best-effort: it uses the lightweight local `en_core_web_sm` model, which misses some names such as "Priya Nair". See [Known v1 Limitations](#known-v1-limitations--deferred-to-v2).

By default the proxy also appends a short note to the `system` prompt of every request, telling Claude to copy tags such as `<AWS_KEY_1>` exactly and not to guess what they hide. Turn it off with `--no-tag-hint`.

The exact matching rules are in [ADR 02](docs/adr/02-code-scoping-and-secret-layers.md).

## Quickstart

The core engine, the Anthropic proxy, the Claude Code hook, the `scan`/`redact` CLI and the evals are implemented. The core types in `src/core/models.py` use only the standard library, so this check needs nothing installed. Tested on Python 3.14. From the repository root:

```bash
python -c "from src.core.models import EntityType; print([e.value for e in EntityType])"
```

This prints the entity types that placeholders are built from.

## Evaluation Results

All data is synthetic, and the numbers come from one Windows 11 laptop with Python 3.14. The samples are small (15 cases per split, 12 bug-fixing tasks), so read them as a check, not as a guarantee. The detector was not changed after these runs.

### Detection

```bash
python evals/eval_detection.py
```

| Split | Configuration | Precision | Recall | F1 | FPR (traps) | Canary blocked | p50 (ms) | p95 (ms) | RSS now / peak (MB) |
|---|---|---|---|---|---|---|---|---|---|
| dev | Regex-only | 1.00 | 0.53 | 0.70 | 0/16 (0%) | 1/1 | 0.03 | 0.06 | 25 / 25 |
| dev | Regex + Entropy | 1.00 | 0.67 | 0.80 | 0/16 (0%) | 1/1 | 0.06 | 0.12 | 25 / 25 |
| dev | Full Hybrid | 0.93 | 0.87 | 0.90 | 1/16 (6%) | 1/1 | 2.93 | 17.75 | 156 / 163 |
| held-out | Regex-only | 1.00 | 0.50 | 0.67 | 0/18 (0%) | 1/1 | 0.03 | 0.05 | 25 / 25 |
| held-out | Regex + Entropy | 0.90 | 0.56 | 0.69 | 1/18 (6%) | 1/1 | 0.05 | 0.13 | 25 / 25 |
| held-out | Full Hybrid | 0.84 | 1.00 | 0.91 | 2/18 (11%) | 1/1 | 7.18 | 17.18 | 156 / 163 |

A detection counts only if its type and exact position match the label. FPR is the share of harmless values, such as UUIDs, Git SHAs and `sort_key` strings, that were masked by mistake. The Full Hybrid finds more, but it also makes more mistakes and uses more time and memory. Regex-only and Regex + Entropy run without Tree-sitter.

Full Hybrid by type, both splits together:

| Type | Labels | Precision | Recall | F1 |
|---|---|---|---|---|
| ANTHROPIC_KEY | 2 | 1.00 | 1.00 | 1.00 |
| AWS_KEY | 2 | 1.00 | 1.00 | 1.00 |
| DB_PASSWORD | 4 | 1.00 | 1.00 | 1.00 |
| EMAIL | 2 | 1.00 | 1.00 | 1.00 |
| GENERIC_SECRET | 4 | 0.80 | 1.00 | 0.89 |
| JWT | 2 | 1.00 | 1.00 | 1.00 |
| PERSON | 9 | 0.70 | 0.78 | 0.74 |
| PHONE | 2 | 1.00 | 1.00 | 1.00 |
| STRIPE_KEY | 2 | 1.00 | 1.00 | 1.00 |
| USERNAME | 2 | 1.00 | 1.00 | 1.00 |

Speed of the Full Hybrid by input size (p95 of the large log is the slowest of 5 runs):

| Input | Configuration | Lines | Runs | p50 (ms) | p95 (ms) |
|---|---|---|---|---|---|
| small (206 characters) | Full Hybrid | 6 | 100 | 16.74 | 20.39 |
| medium (4200 characters) | Full Hybrid | 148 | 30 | 44.29 | 72.38 |
| large (188106 characters) | Full Hybrid | 3000 | 5 | 7488.7 | 11364.09 |

### Can Claude still fix the bug?

```bash
python evals/eval_claude_fidelity.py --dry-run   # offline check of the tasks
python evals/eval_claude_fidelity.py --bedrock   # live and billed
```

Claude Haiku 5.5 (`us.anthropic.claude-haiku-5-5`) was asked to fix 6 Python and 6 JavaScript bugs, once per setup. SafePrompt restored the secrets, then unit tests checked the code.

| Setup | Code parses | Tests pass | All tags kept | Median latency (ms) | Input tokens | Output tokens | Estimated cost (USD) |
|---|---|---|---|---|---|---|---|
| Unmasked control | 12/12 | 12/12 | n/a | 1831 | 2502 | 4171 | 0.0026 |
| Masked + basic prompt | 12/12 | 12/12 | 11/12 | 1936 | 2487 | 4126 | 0.0025 |
| Masked + skill | 12/12 | 11/12 | 12/12 | 2343 | 24651 | 6025 | 0.0060 |

With the basic prompt, masking did not stop Claude from fixing these bugs. The one failure, with the skill, was `f"Bearer{SERVICE_TOKEN}"`: masking the whole string hid the missing space. This is a single run per setup, so a difference of one task can be chance. **The skill did not improve the result here**, and it used about ten times as many input tokens. These tasks do not cover what the skill is mainly for, such as questions about a hidden value or a missing one. The cost is an estimate from Anthropic's list prices plus 10% for a regional endpoint.

Full reports, including every failure: [detection](evals/results/detection_summary.md) and [bug fixing](evals/results/fidelity_summary.md).

## Known v1 Limitations & Deferred to v2

- **Indian names are missed more often.** With `en_core_web_sm`, the Full Hybrid found 2 of 4 Indian names and 5 of 5 others. It missed "Priya Nair" and "Rohan Deshmukh". The sample is too small for a reliable rate, and other non-Western names were not measured separately.
- **Some harmless text is masked.** Examples from the evals: `Kafka`, `user_id` and `ANTHROPIC_API_KEY=` as names, and a base64 string as a secret.
- **Masking can hide the bug itself.** In `f"Bearer{SERVICE_TOKEN}"` the missing space was the bug, but the whole string was masked. With the skill, Claude kept that tag and the fix failed.
- **Large logs are slow.** A 3,000-line log took about 7.5 seconds (median), and longer when the laptop was busy. Roughly 6.5 seconds of that is Presidio's name and phone detection; Tree-sitter takes about 1 second.
- **Short and full names are not linked.** "Sarah Johnson" and "Sarah" get separate tags, in one message or across turns. Both are masked when detected, so linking them would help Claude's understanding, not privacy.
- **The skill costs tokens.** [`masked-code-debug`](skills/masked-code-debug/SKILL.md) used about 10 times as many input tokens in the evals. It is meant for questions about hidden values or missing tags, not for standard bug fixes. Those cases have not been evaluated yet.
- **Restored answers contain real secrets again.** The proxy puts the real values back on your machine. Treat its answers as sensitive and check them before you share or commit them.
- **The hook does not see tool output.** A secret printed by a command or read from a file still reaches Claude unless the proxy is used.

**Out of scope for v1:**

- unquoted values in `.env` files and shell exports, such as `DB_PASS=...` (known key formats such as `AKIA...` and quoted values are still caught)
- transformer models for name detection
- linking names across turns
- skipping name detection on large logs

## Documentation

- [Architecture](docs/architecture.md): system overview, module map and evaluation plan
- [ADR 01: Local deterministic boundary](docs/adr/01-local-deterministic-boundary.md)
- [ADR 02: Code scoping and secret layers](docs/adr/02-code-scoping-and-secret-layers.md)
- [ADR 03: Local PII detection with Presidio](docs/adr/03-local-pii-detection-presidio.md)
- [ADR 04: RAM vault and SSE restorer](docs/adr/04-ram-vault-and-sse-restorer.md)
- [Skill: masked-code-debug](skills/masked-code-debug/SKILL.md): teaches an AI agent to work with masked code without altering or inventing tags
- [Phase 1 PII notes](docs/phase-1-pii-notes.md): Presidio and spaCy background; the measured results are in ADRs 02 and 03
