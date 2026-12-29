# ADR 03: Local PII detection with Presidio

[README](../../README.md) · [Architecture](../architecture.md)

- **Status:** Accepted
- **Date:** 2026-12-29
- **Decider:** Author (solo project)

## Context

Names and phone numbers in comments have no fixed format like an API key, so regex alone is not enough. Detection must stay on the machine and be light enough to run beside an editor.

Phase 1 compared Presidio with two spaCy models:

| | `en_core_web_sm` | `en_core_web_lg` |
|---|---|---|
| Load time (excludes ~2.5 s of imports) | 316–541 ms | 1038–1183 ms |
| RAM added / process total | +129 MB / ~161 MB | +705 MB / ~736 MB |
| Average inference per call | 5.1–5.5 ms (one run: 8.8 ms) | 5.4–5.5 ms |
| Flagged `Math.ma` and `service.py` as URLs | Yes | Yes |
| Missed `admin@prod.internal` | Yes | Yes |
| Other false positives | `// TODO` (PERSON), `Contact` (LOCATION) | `auth` (ORGANIZATION) |
| Found the name in `call Priya if prod fails` | **No** | Yes |

These runs used one Windows 11 machine with Python 3.14 and small hand-written samples. They guide the design; they are not accuracy benchmarks.

## Decision

Layer 3 is Presidio, tuned for code comments:

- **Model:** `en_core_web_sm` by default, with the model name configurable.
- **Entities:** only `PERSON` (score ≥ 0.6) and `PHONE_NUMBER` (score ≥ 0.4). Layer 1 handles emails.
- **Noise reduction:** strip comment prefixes (`#`, `//`) and allowlist code markers (`TODO`, `FIXME`, `NOTE`, `HACK`, `XXX`, `BUG`, `WARN`).

In PRvL [1], a small NER model matched LLMs on in-domain recall but over-masked, while LLMs took about 1.5 s or more per 150 tokens. PRvL did not test Presidio or spaCy, so it supports using a small local model in general, not this configuration.

## Alternatives Considered

| Option | Verdict |
|---|---|
| **Presidio + `en_core_web_sm`** | Chosen: about 575 MB less RAM than `lg` |
| Presidio + `en_core_web_lg` | Not the default: found "Priya", but uses more RAM and loads more slowly |
| Raw spaCy | Rejected: no built-in phone recognizer or scoring |
| GLiNER-PII | v2 option behind the detector interface; expected to be heavier on CPU (PyTorch), not measured |
| Cloud DLP | Rejected: data leaves the machine |

## Consequences & Trade-offs

- **Names:** `sm` misses some single-token names that `lg` finds, such as "Priya". The evals show the same weakness; see the [name results](../../evals/results/detection_summary.md#full-hybrid-by-type-both-splits).
- **Phones:** Presidio scores a number 0.4 without a nearby context word and 0.75 with one. The 0.4 threshold keeps numbers such as the one in `Contact Priya Sharma at 415-555-0132`, but may add false positives on other digit strings; not measured.
- **Start-up:** a new process needs about 3 s before Layer 3 is ready, including about 2.5 s of imports. This affects the CLI. The hook skips Layer 3, so it stays fast but does not check names or phone numbers.
- **Large logs:** Layer 3 takes most of the time on large inputs. See [speed by input size](../../evals/results/detection_summary.md#speed-by-input-size).

## References

1. Garza et al., [*PRvL: Quantifying the Capabilities and Risks of Large Language Models for PII Redaction*](https://arxiv.org/abs/2508.05545), Aug 2025.
