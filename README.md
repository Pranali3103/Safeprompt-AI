# SafePrompt AI

SafePrompt AI is a local-first secret and PII boundary for AI coding agents.
It is designed to replace secrets and personal data with typed placeholders such as `<AWS_KEY_1>` before a request leaves your machine, then restore the real values in the response.
Detection is deterministic and runs locally: no second LLM screens your code.

![SafePrompt trust boundary: laptop vs. cloud LLM](docs/assets/safeprompt-architecture.png)

> *Note: SafePrompt's detection and masking engine (`src/core/`) has zero LLM SDK imports. v1 ships with the local Anthropic proxy and Claude Code hook first; OpenAI/ChatGPT, Gemini, or other coding tools plug in as thin adapters under `src/adapters/` without touching the core.*

## Quickstart

Only the core types in `src/core/models.py` are implemented so far. They use only the standard library, so there is nothing to install. Tested on Python 3.14. From the repository root:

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
- [Phase 1 PII notes](docs/phase-1-pii-notes.md): Presidio and spaCy background; the measured results are in ADRs 02 and 03
