# SafePrompt AI

SafePrompt AI is a local-first secret and PII boundary for AI coding agents.
It is designed to replace secrets and personal data with typed placeholders such as `<AWS_KEY_1>` before a request leaves your machine, then restore the real values in the response.
Detection is deterministic and runs locally: no second LLM screens your code.

![SafePrompt trust boundary: laptop vs. cloud LLM](docs/diagram/safeprompt-architecture.png)

> *Note: SafePrompt's detection and masking engine (`src/core/`) has zero LLM SDK imports. v1 ships with the local Anthropic proxy and Claude Code hook first; OpenAI/ChatGPT, Gemini, or other coding tools plug in as thin adapters under `src/adapters/` without touching the core.*

## Status

Early development. **There is no working proxy, hook or masking yet**; the design is documented and the core types are in place.

| Component | State |
|---|---|
| `src/core/models.py`: typed contracts, `CanaryTripError`, byte-to-character offset helpers | Implemented |
| `src/core/`: `parser.py`, `detector.py`, `vault.py`, `restorer.py` | Planned |
| `src/adapters/`: `proxy.py`, `hook.py` | Planned |
| Tests, evaluation harness, `masked-code-debug` skill | Planned |

## Quickstart

`models.py` uses only the standard library, so there is nothing to install. It has been run on Python 3.14. From the repository root:

```bash
python -c "from src.core.models import EntityType; print([e.value for e in EntityType])"
```

This prints the entity types that placeholders are built from.

## Documentation

- [Architecture](docs/architecture.md): system overview, module map and evaluation plan
- [ADR 0001: Local deterministic boundary](docs/adr/0001-local-deterministic-boundary.md)
- [ADR 0002: Code scoping and secret layers](docs/adr/0002-code-scoping-and-secret-layers.md)
- [ADR 0003: Local PII detection with Presidio](docs/adr/0003-local-pii-detection-presidio.md)
- [ADR 0004: RAM vault and SSE restorer](docs/adr/0004-ram-vault-and-sse-restorer.md)
- [Phase 1 PII notes](docs/0002-pii-detection-benchmarks.md): Presidio and spaCy background; the measured results are in ADRs 0002 and 0003
