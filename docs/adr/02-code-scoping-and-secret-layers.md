# ADR 02: Code scoping and secret layers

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

What v1 does and does not try to catch is defined in the README's [v1 Scope (Threat Model & Non-Goals)](../../README.md#v1-scope-threat-model--non-goals). This ADR covers the rules that implement it.

## Decision

### Scoping with tree-sitter

- Extract strings, comments and `parent_var` (the variable a string is assigned to). The variable name in an environment lookup, such as `os.getenv("STRIPE_KEY")` or `process.env["STRIPE_KEY"]`, gets no `parent_var`; a fallback value does. Handle stack traces, prose and code that does not parse as plain text, and also extract quoted assignments from it, so `Fix this: DB_PASS = "..."` gets the Layer 2 check. Unquoted values are not extracted.
- Convert offsets immediately: tree-sitter returns UTF-8 bytes, which drift from Python character positions on non-ASCII text.
- Keep the quotes when masking, because string ranges include them and the result must stay valid syntax.
- Fetch grammars at install time for offline use; by default they download on first use.
- Create parsers with `tree_sitter.Parser(get_language(name))`, as language pack 2.2.0 requires.

On the small Phase 1 samples, parse and walk took under 0.5 ms in most runs, with one Python run at 0.96 ms. A later rerun took 1.50 ms for Python and 0.56 ms for JavaScript. Time grows with input size: a 3,000-line log takes about 1 second.

### Layer 1: compiled regex

Custom patterns using Python's built-in `re.compile()`, with no third-party scanner:

- vendor keys (`AKIA`, `sk-ant-`, `sk_test_`)
- JWTs
- the password in a database URI, such as `postgres://app:<DB_PASSWORD_1>@db.shop.internal:5432/orders`
- emails, including `.internal`, `.local` and `.corp`, but not the Git SSH remotes `git@github.com`, `git@gitlab.com` and `git@bitbucket.org`
- usernames in `/Users/<name>/`, `/home/<name>/`, `C:\Users\<name>` and `C:/Users/<name>`, including escaped backslashes; only `<name>` is masked
- credentials in `Authorization: Bearer`, `Basic` or `Token` headers, including in comments and logs, with the same placeholder and ordinary-word checks as Layer 2

### Layer 2: keyword assignment, or entropy

Both rules skip UUIDs, `http(s)://` URLs, Git SSH URLs (`git@<host>:<owner>/<repo>`), file paths and strings with whitespace. `parent_var` then selects one rule:

| `parent_var` | Rule | Flags a string when |
|---|---|---|
| Sensitive | Keyword assignment | it has at least 6 characters and is not a placeholder |
| Neutral or missing | Shannon entropy | length ≥ 20, entropy ≥ 4.3, at least 3 character classes, and it is not a 40-character hex Git SHA |

**Sensitive names** are matched as whole words after splitting snake_case and camelCase, so `apiKey` matches and `author` does not:

- **Words:** `pass`, `passwd`, `password`, `passwords`, `pwd`, `secret`, `secrets`, `token`, `tokens`, `auth`, `authorization`, `cred`, `creds`, `credential`, `credentials`, `apikey`, `key`, `keys`.
- **Joined names:** words ending in `password`, `passwd`, `pwd` or `pass` also match, such as `PGPASSWORD` and `dbpass`. The exceptions are `compass`, `encompass`, `bypass`, `surpass`, `trespass`, `overpass` and `underpass`.
- **Lookup keys:** `key` or `keys` does not count directly next to `sort`, `primary`, `foreign`, `cache`, `lookup`, `index`, `partition`, `routing`, `group`, `order`, `dict`, `map`, `item`, `react`, `join` or `merge`. `sort_key` is neutral; `group_api_key` is sensitive.
- **Metadata:** a name is neutral if its last word is `error`, `err`, `msg`, `message`, `label`, `prompt`, `path`, `file`, `dir`, `url`, `uri`, `host`, `port`, `env`, `name`, `field`, `type`, `len`, `length`, `count`, `timeout` or `ttl`.

**Auth headers:** in a string such as `"Bearer abc123real"` (also `Basic` and `Token`, with or without an `Authorization:` prefix), only the credential is masked. It needs at least 6 characters and must not be a placeholder. In a neutral variable it also needs at least 2 character classes and must not be an ordinary word, so `"Token expired"` is left alone.

**Placeholders** must match the whole value, ignoring case, so a real secret that only contains `test` is still caught:

- `changeme`, `password`, `secret`, `token`, `example`, `sample`, `placeholder`, `dummy`, `test`, `testing`, `none`, `null`, `true`, `false`, `default`, `undefined`, `todo`, `redacted`
- `your_` or `my_` followed only by letters and underscores, and anything in the form `<...>`
- one repeated character, such as `********`
- variable references such as `$DB_PASS`, `${SECRET}` and `{token}`, but not hashes such as `$2b$12$...`

**Why sensitive names do not use entropy:** entropy per character is limited by length. A string of n characters scores at most log2(n), so 11 characters cannot pass 3.46 bits, and each repeated character lowers the score. `P@ss9!xQ` scores 2.75. No threshold separates short human passwords from ordinary words, but the variable name does. Entropy stays useful for long random strings with no helpful name.

The keyword rule is inspired by the detect-secrets `KeywordDetector` [1] and Bandit B105 [2]. Its detections use the `ENTROPY` layer value, which covers all of Layer 2.

### Overlaps

A canary stops the request before any overlap is considered. For the other layers:

- If one span strictly encloses another, the wider span is kept, so `Zq8$k@corp.internal!7Lm#x2` is masked as one secret instead of leaking the characters around the email.
- Inside a database URI, only the password is masked. Findings that would split it are dropped: in `Winter#2026x@db.shop.internal`, the end of the password and the host look like an email address, and masking that would leak `Winter#`.
- For identical spans and partial overlaps, the higher-priority layer wins (`REGEX > ENTROPY > PRESIDIO`), then the longer span, then the higher confidence.

## Alternatives Considered

| Option | Verdict |
|---|---|
| **Keyword assignment for sensitive names, entropy for neutral ones** | Chosen: no dependencies |
| Entropy thresholds for sensitive names | Rejected: missed short passwords and those with repeated characters |
| Betterleaks BPE token efficiency (`cl100k_base`) | First v2 upgrade if evals show entropy noise; not measured |
| Live verification (TruffleHog style) | Rejected: needs network calls in the hot path |
| Presidio's built-in regexes | Rejected: flagged `Math.ma` and `service.py` as URLs and missed `admin@prod.internal` |

## Consequences & Trade-offs

- **Hex secrets:** Layer 2 never flags hex in a neutral variable, because hex cannot exceed 4 bits per character.
- **Database URIs stay readable:** the username, host, port and database name reach the model, so it can give a usable command. In exchange, internal host names are exposed. A password containing `@` is masked up to the last `@` in the URI.
- **Tags need explaining:** without help, the model may describe the tag instead of the hidden value. The proxy therefore appends a fixed note as the last part of `system`: a new text block without `cache_control` when `system` is a list, otherwise plain text. It is sent with every request, even without secrets, because adding it later would change the prefix used for caching and the check on thinking blocks. `--no-tag-hint` turns it off.
- **Over-masking:** the keyword rule does not measure randomness, so it also masks harmless values such as `key = "username"` and `password = input("Password:")`. Masked values are restored in the response, but the model does not see them.
- **Names outside the word list:** other names such as `passphrase`, `secretkey` and `authtoken` count as neutral, so short secrets in them are missed.
- **Skipped secrets:** a real password that is also a placeholder word, has fewer than 6 characters or contains whitespace is missed. Without the `Authorization:` prefix, `Bearer <token>` is recognized only when it is the whole string. Tokens with a known format are still caught.
- **Partial overlaps can expose part of a secret:** when neither span encloses the other, the losing span is discarded and its remaining characters stay unmasked.
- **URLs:** skipping `http(s)://` also skips credentials embedded in them.
- **Languages:** Python, JavaScript and TypeScript first; `.env`, YAML and JSON later.
- **Hidden secrets:** base64, obfuscated and split secrets are out of scope.

## References

- [Phase 1 PII notes](../phase-1-pii-notes.md)
- [ADR 03](03-local-pii-detection-presidio.md): Layer 3 and the Presidio measurements

1. Yelp, [*detect-secrets*](https://github.com/Yelp/detect-secrets).
2. PyCQA, [*Bandit B105: hardcoded_password_string*](https://bandit.readthedocs.io/en/latest/plugins/b105_hardcoded_password_string.html).
