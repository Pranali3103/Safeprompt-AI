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

`PERSON`/`PHONE` detection is best-effort: it uses the lightweight local `en_core_web_sm` model, which may miss some names such as "Priya". Recall will be measured in the Step 5 evals.

By default the proxy also appends a short note to the `system` prompt of every request, telling Claude to copy tags such as `<AWS_KEY_1>` exactly and not to guess what they hide. Turn it off with `--no-tag-hint`.

The exact matching rules are in [ADR 02](docs/adr/02-code-scoping-and-secret-layers.md).

## Quickstart

The core engine, the Anthropic proxy, the Claude Code hook and the `scan`/`redact` CLI are implemented; the evals are not. The core types in `src/core/models.py` use only the standard library, so this check needs nothing installed. Tested on Python 3.14. From the repository root:

```bash
python -c "from src.core.models import EntityType; print([e.value for e in EntityType])"
```

This prints the entity types that placeholders are built from.

## Documentation

- [Architecture](docs/architecture.md): system overview, module map and evaluation plan
- [ADR 01: Local deterministic boundary](docs/adr/01-local-deterministic-boundary.md)
- [ADR 02: Code scoping and secret layers](docs/adr/02-code-scoping-and-secret-layers.md)
- [ADR 03: Local PII detection with Presidio](docs/adr/03-local-pii-detection-presidio.md)
- [ADR 04: RAM vault and SSE restorer](docs/adr/04-ram-vault-and-sse-restorer.md)
- [Skill: masked-code-debug](skills/masked-code-debug/SKILL.md): teaches an AI agent to work with masked code without altering or inventing tags
- [Phase 1 PII notes](docs/phase-1-pii-notes.md): Presidio and spaCy background; the measured results are in ADRs 02 and 03
