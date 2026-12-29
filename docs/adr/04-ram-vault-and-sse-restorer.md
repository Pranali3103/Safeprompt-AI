# ADR 04: RAM vault and SSE restorer

[README](../../README.md) · [Architecture](../architecture.md)

- **Status:** Accepted
- **Date:** 2026-12-29
- **Decider:** Author (solo project)

## Context

The developer needs real values back in the response, so the mapping from placeholder to secret must exist somewhere. Storing it creates a new place for secrets to leak.

Responses also arrive as server-sent events (SSE), and a placeholder can be split across chunks: `<GENERIC_` in one and `SECRET_1>` in the next. Restoring each chunk separately would miss it.

## Decision

**Ephemeral RAM vault.** `<TYPE_#>` placeholders map to real values in memory only. The mapping is never written to disk or logs and is wiped on completion. Fields holding raw secrets in `models.py` use `repr=False`, so printing or logging those objects does not show them.

**Streaming tail buffer.** The restorer holds back only the end of a chunk that could still become a placeholder and sends everything else at once.

- Only strict placeholders matching `<[A-Z_]+_[0-9]+>` are restored.
- Held text is released as soon as it can no longer match. `<Button>` is released at the `u` and `Array<string>` at the `s`, so JSX tags and TypeScript generics pass through unchanged.

## Alternatives Considered

| Option | Verdict |
|---|---|
| **In-memory dictionary** | Chosen |
| Disk or SQLite vault | Rejected: persists secrets on disk |
| **Streaming tail buffer** | Chosen |
| Buffering the full response | Rejected: breaks streaming and delays the first token |

## Consequences & Trade-offs

- **State is lost on exit,** so there is no compliance or SIEM audit trail.
- **Scope is a single request.** The proxy uses a new vault each time and masks the re-sent conversation again. A placeholder that appears only in an earlier request cannot be restored.
- **Entity type names must fit the pattern.** All current `EntityType` values do; a name containing a digit, such as `IPV4`, would not.

## References

- [ADR 01](01-local-deterministic-boundary.md): the boundary this vault sits inside
- [Vault lifecycle](../architecture.md#proxy-request-lifecycle): when the proxy creates and clears it
