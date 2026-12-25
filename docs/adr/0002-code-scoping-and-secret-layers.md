# ADR 0002: Code scoping and secret layers

**Status:** Proposed | **Date:** 2026-12-25

## Context

Scanning raw source as plain text flags ordinary code, and masking the wrong characters breaks syntax. Some secrets have a fixed format that a regex can match; others are just random-looking strings.

Entropy alone cannot separate those strings from harmless ones. Phase 1 measured, in bits per character:

| Secret | Entropy | Harmless look-alike | Entropy |
|---|---|---|---|
| `aws_key` | 3.684 | `trap_git_sha` | 3.825 |
| `custom_pass` | 4.000 (maximum for 16 characters) | `trap_url_path` | 4.257 |

A threshold low enough to catch either secret also flags at least one look-alike.

Phase 1 ran on one Windows 11 machine with Python 3.14 and small hand-written samples. The results guide the design; they are not accuracy benchmarks.

## Decision

### Scoping with tree-sitter

- Extract strings, comments and `parent_var` (the variable a string is assigned to). Handle stack traces and prose as plain text.
- Convert offsets immediately: tree-sitter returns UTF-8 bytes, which drift from Python character positions on non-ASCII text.
- Keep the quotes when masking, because string ranges include them and the result must stay valid syntax.
- Fetch grammars at install time for offline use; by default they download on first use.
- Create parsers with `tree_sitter.Parser(get_language(name))`, as language pack 2.2.0 requires.

Parse and walk took under 0.5 ms in most Phase 1 runs, with one Python run at 0.96 ms. A later rerun took 1.50 ms for Python and 0.56 ms for JavaScript.

### Layer 1: compiled regex

Custom patterns using Python's built-in `re.compile()`, with no third-party scanner:

- vendor keys (`AKIA`, `sk-ant-`, `sk_test_`)
- JWTs
- database URIs with credentials
- emails, including `.internal`, `.local` and `.corp`
- usernames in `/Users/<name>/` and `/home/<name>/`

### Layer 2: allowlist, then contextual entropy

Skip UUIDs, `http(s)://` URLs, file paths and strings with whitespace. Skip 40-character hex Git SHAs only when `parent_var` is neutral.

Then flag a string that meets every condition in any matching row:

| `parent_var` | Length | Entropy | Character classes |
|---|---|---|---|
| Sensitive: mixed-character passwords | ≥ 8 | ≥ 3.5 | ≥ 3 |
| Sensitive: hex and alphanumeric secrets | ≥ 16 | ≥ 3.5 | ≥ 2 |
| Neutral | ≥ 20 | ≥ 4.3 | ≥ 3 |

Sensitive names contain `pass`, `pwd`, `secret`, `token`, `key`, `auth` or `cred`. The 16-character minimum avoids short two-class false positives such as `service12345`.

### Overlaps

Higher-priority layers take precedence (`CANARY > REGEX > ENTROPY > PRESIDIO`), and overlapping lower-priority spans are discarded.

## Alternatives Considered

| Option | Verdict |
|---|---|
| **Contextual entropy + character classes** | Chosen: no dependencies |
| Betterleaks BPE token efficiency (`cl100k_base`) | First v2 upgrade if evals show entropy noise; not measured |
| Live verification (TruffleHog style) | Rejected: needs network calls in the hot path |
| Presidio's built-in regexes | Rejected: flagged `Math.ma` and `service.py` as URLs and missed `admin@prod.internal` |

## Consequences & Trade-offs

- **Hex secrets:** random hex often falls below 3.5 bits. In a simulation of 20,000 random strings per length, the sensitive two-class rule missed about 90% at 16 characters, 55% at 24, 19% at 32 and 5% at 40. Layer 2 never flags hex in a neutral variable.
- **Overlaps can expose part of a secret:** if a short regex match sits inside a longer entropy match, discarding the longer span leaves the rest unmasked. With a sample email regex, `Zq8$k@corp.internal!7Lm#x2` became `Zq8$<EMAIL_1>!7Lm#x2`.
- **URLs:** skipping `http(s)://` also skips credentials embedded in them.
- **Languages:** Python, JavaScript and TypeScript first; `.env`, YAML and JSON later. TypeScript is not yet tested.
- **Hidden secrets:** base64, obfuscated and split secrets are out of scope.

## References

- [Phase 1 PII notes](../0002-pii-detection-benchmarks.md)
- [ADR 0003](0003-local-pii-detection-presidio.md): Layer 3 and the Presidio measurements
