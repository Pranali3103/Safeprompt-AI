# SafePrompt AI

SafePrompt finds secrets and personal data in code and logs on your own machine and replaces them with tags such as `<AWS_KEY_1>` before the text reaches an AI model.
Its local proxy puts the real values back into the answer, and detection uses fixed rules and a small local language model, never a second LLM.

**[Architecture](docs/architecture.md)** · **ADRs** [01](docs/adr/01-local-deterministic-boundary.md) [02](docs/adr/02-code-scoping-and-secret-layers.md) [03](docs/adr/03-local-pii-detection-presidio.md) [04](docs/adr/04-ram-vault-and-sse-restorer.md) · **Evals** [detection](evals/results/detection_summary.md) [bug fixing](evals/results/fidelity_summary.md) · **[Agent Skill](skills/masked-code-debug/SKILL.md)**

```text
┌─ Your machine ───────────────────────────────────────────────────┐
│ Claude Code ──> Hook: allows or blocks, never masks              │
│ Terminal ─────> CLI:  scans or redacts files                     │
│                                                                  │
│ Proxy, hook and CLI all use the same core engine:                │
│ canary, regex, keyword + entropy, Presidio                       │
│                                                                  │
│ AI tool                                                          │
│   │ ▲                                                            │
│   │ │  postgres://app:Winter2026x@db.internal/orders             │
│   ▼ │                                                            │
│ Proxy: masks requests, restores replies                          │
└───┬─▲────────────────────────────────────────────────────────────┘
    │ │  postgres://app:<DB_PASSWORD_1>@db.internal/orders
    ▼ │
  Cloud LLM
```

Only the password in the database URI is masked. The user, host and database name stay visible, so the model can still give a usable command.

**In detail:** see the [trust boundary](docs/architecture.md#trust-boundary) for what stays on your laptop and what reaches the cloud, and [Inside SafePrompt Local](docs/architecture.md#inside-safeprompt-local) for each step of the engine.

## Prior Art & Positioning

Masking and restoring secrets is not a new idea. This is what each approach leaves open:

| Approach | What it does | What it leaves open |
|---|---|---|
| [Claude Code controls](https://code.claude.com/docs/en/security) | Permissions, deny rules and a sandbox limit what Claude can read and run | They control access. The security docs describe no masking inside content that Claude is allowed to read |
| LiteLLM with [Presidio](https://docs.litellm.ai/docs/proxy/guardrails/pii_masking_v2) | A gateway masks personal data and can restore it | Needs two Presidio containers. [Secret detection](https://docs.litellm.ai/docs/proxy/guardrails/secret_detection) is a separate Enterprise feature that replaces values with `[REDACTED]` |
| Proxies with Gitleaks rules, such as [lmsk](https://github.com/HugoLopes45/lmsk), [veil](https://github.com/gamaro7/veil) and [llm-redact-proxy](https://github.com/CupOfGeo/llm-redact-proxy) | Mask and restore locally, with far more key formats than SafePrompt | Their READMEs do not describe using the syntax tree to choose what to scan |
| [Cloud DLP](https://docs.cloud.google.com/sensitive-data-protection/docs/sensitive-data-protection-overview) | A managed API inspects and de-identifies content | The raw text must first be sent to the cloud service |

**The gap SafePrompt targets** is the combination: it reads Python, JavaScript and TypeScript syntax to decide what to check, detects names and phone numbers locally, keeps the secret mapping in memory only, and publishes whether Claude can still fix masked code. If you need the widest range of key formats, a Gitleaks-based tool is the better choice today.

## Measured Evaluation Results

All data is synthetic, the samples are small, and timings come from one Windows 11 laptop. Treat these numbers as a check, not a guarantee.

**Detection:** 15 cases per split. A result counts only if the type and exact position are right.

| Split | Configuration | Precision | Recall | F1 | FPR (traps) | Canary blocked | p50 (ms) | p95 (ms) | RSS now / peak (MB) |
|---|---|---|---|---|---|---|---|---|---|
| dev | Regex-only | 1.00 | 0.53 | 0.70 | 0/16 (0%) | 1/1 | 0.03 | 0.06 | 25 / 25 |
| dev | Regex + Entropy | 1.00 | 0.67 | 0.80 | 0/16 (0%) | 1/1 | 0.06 | 0.12 | 25 / 25 |
| dev | Full Hybrid | 0.93 | 0.87 | 0.90 | 1/16 (6%) | 1/1 | 2.93 | 17.75 | 156 / 163 |
| held-out | Regex-only | 1.00 | 0.50 | 0.67 | 0/18 (0%) | 1/1 | 0.03 | 0.05 | 25 / 25 |
| held-out | Regex + Entropy | 0.90 | 0.56 | 0.69 | 1/18 (6%) | 1/1 | 0.05 | 0.13 | 25 / 25 |
| held-out | Full Hybrid | 0.84 | 1.00 | 0.91 | 2/18 (11%) | 1/1 | 7.18 | 17.18 | 156 / 163 |

FPR is the share of harmless values, such as UUIDs and Git SHAs, that were masked by mistake. The Full Hybrid finds more, but makes more mistakes and uses more time and memory.

**Can Claude still fix the bug?** Claude Haiku 5.5 was asked to fix 12 Python and JavaScript bugs. Unit tests checked the restored code.

| Setup | Code parses | Tests pass | All tags kept | Median latency (ms) | Input tokens | Output tokens | Estimated cost (USD) |
|---|---|---|---|---|---|---|---|
| Unmasked control | 12/12 | 12/12 | n/a | 1831 | 2502 | 4171 | 0.0026 |
| Masked + basic prompt | 12/12 | 12/12 | 11/12 | 1936 | 2487 | 4126 | 0.0025 |
| Masked + skill | 12/12 | 11/12 | 12/12 | 2343 | 24651 | 6025 | 0.0060 |

- **Single run per arm,** so a difference of one task can be chance.
- **The one failure was `f"Bearer{SERVICE_TOKEN}"`.** The bug was a missing space, but the whole string was masked, which hid it. With the skill, Claude kept the tag, and the bug stayed.
- **The [skill](skills/masked-code-debug/SKILL.md) did not help here** and used about 10 times as many input tokens. It is designed for hidden values and missing tags, which `evals/` does not benchmark yet.

Results by type, input size and failure are in the [detection](evals/results/detection_summary.md) and [bug-fixing](evals/results/fidelity_summary.md) reports. To repeat the offline detection run, use `pip install -e ".[evals]"`, then `python evals/eval_detection.py`. It overwrites the reports.

## 5-Minute Quickstart

Needs Python 3.10 or later; tested on 3.14. In a virtual environment, from the repository root:

```bash
pip install -e .
python -m spacy download en_core_web_sm
```

The code parsers download on first use. After that, detection works offline.

### A. Mask text offline

```bash
echo 'DB_PASS = "hunter2!x"  # ask Sarah Johnson' | python -m src.adapters.cli redact -
# DB_PASS = "<GENERIC_SECRET_1>"  # ask <PERSON_1>
```

`scan` lists what would be masked. Both commands also accept a file path instead of `-`.

### B. Run the proxy

```bash
python -m src.adapters.anthropic_proxy
```

In the terminal where you start your AI tool:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8000    # PowerShell: $env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8000"
```

- `--mock` answers locally, so you can try it without calling Anthropic.
- `--no-tag-hint` stops the proxy from adding a [short note about tags](docs/architecture.md#tag-hint) to each request.
- Claude Code on Amazon Bedrock does not use this address. Use the hook there.

### C. Set up the Claude Code hook

The hook blocks prompts and tool calls that contain a secret or an email address. It cannot mask them. Save this as `safeprompt-hook.json`:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {"hooks": [{"type": "command", "command": "python -m src.adapters.claude_hook", "timeout": 30, "onFailure": "block"}]}
    ],
    "PreToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "python -m src.adapters.claude_hook", "timeout": 30, "onFailure": "block"}]}
    ]
  }
}
```

With the virtual environment active, start Claude Code:

```bash
claude --settings safeprompt-hook.json
```

`onFailure` needs Claude Code 2.1.295 or later. Without it, a hook that cannot start lets everything through. Test the setup with a fake secret first.

**Optional:** the [`masked-code-debug` skill](skills/masked-code-debug/SKILL.md) teaches Claude how to work with tags. To use it, copy its folder into `.claude/skills/`.

## Known v1 Limitations & Deferred to v2

**Measured or observed in v1**

- **Indian names are missed more often.** `en_core_web_sm` found 2 of 4 Indian names and 5 of 5 others. The sample is too small for a reliable rate.
- **Some harmless text is masked,** such as `Kafka` as a name or a base64 string as a secret.
- **Masking can hide a bug** inside the masked text, as in the `f"Bearer{SERVICE_TOKEN}"` failure above.
- **Large logs are slow.** A 3,000-line log took about 7.5 seconds, and longer on a busy laptop. About 85–90% of that is Presidio; Tree-sitter takes about 1 second. Skipping name detection on large logs is deferred.
- **Short and full names are not linked.** "Sarah Johnson" and "Sarah" get separate tags, within one message and across turns. Both are masked when detected.
- **Unquoted `.env` and shell values are missed,** such as `DB_PASS=Winter2026xq`. Quoted exports and known key formats such as `AKIA...` are caught.
- **Restored answers contain real secrets again.** Treat them as sensitive before you share or commit them.
- **The hook does not see tool output,** so a secret in a file or command result still reaches Claude. The proxy does scan tool results.
- **The proxy has not been tested directly against `api.anthropic.com`,** only in mock mode and through a Bedrock test script.

**Structural: fixed rules cannot see these**

- **Hidden secrets:** base64-encoded, obfuscated, split across strings or files, or built at runtime.
- **Indirect personal data:** text that identifies someone without a name, such as "the only nurse on the night shift".
- **Refactored variable names:** a short password is found by its variable name, so it is missed once it moves to a neutral name such as `value`.
- **Other content:** names and phone numbers inside code strings are skipped to reduce noise. Images and documents are forwarded without masking.

**Also deferred:** transformer models for name detection, more vendor key formats, and full parsing of `.env`, YAML, JSON and TOML.

## License

[MIT](LICENSE)
