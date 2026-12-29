"""Find secrets and PII in parsed nodes: canary, regex, assigned secrets and entropy, then Presidio."""
import re
from bisect import bisect_right
from collections import Counter
from functools import lru_cache
from math import log2
from typing import Any, Iterable, Iterator, Optional

from src.core.models import CanaryTripError, Detection, DetectionLayer, EntityType, TargetNode

DEFAULT_SPACY_MODEL = "en_core_web_sm"

# --- Layer 1: regex. A pattern with a group reports only that group. ---

# In source text, the n of an escaped newline (\n) is not part of the email after it
_EMAIL_START = r"(?:(?<=\\[nrt])|(?<![\w.%+-])(?<!\\(?=[nrt])))"
# Git SSH remotes such as git@github.com:org/repo.git are not email addresses
_NOT_GIT_REMOTE = r"(?!git@(?:github\.com|gitlab\.com|bitbucket\.org)(?![\w-]|\.\w))"

# Only the password (the group) is masked. It runs to the last "@", because it may contain one itself.
# The length limit keeps long text without an "@" fast.
# The lookahead skips templates and tags such as postgres://{user}:{password}@{host}
DB_URI = re.compile(r"(?:postgres(?:ql)?|mysql|mariadb|mssql|mongodb|rediss?|amqps?)(?:\+\w+)?://"
                    r"[^\s:/@\"'`]*:(?!\$?\{[^}]*\}@|<[^<>]*>@)([^\s\"'`]{1,2048})@[^\s\"'`<>]+", re.IGNORECASE)

REGEX_RULES = [
    (EntityType.AWS_KEY, "AWS access key format",
     re.compile(r"(?<![A-Z0-9])AKIA[A-Z0-9]{16}(?![A-Z0-9])")),
    (EntityType.ANTHROPIC_KEY, "Anthropic key format",
     re.compile(r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{10,}")),
    (EntityType.STRIPE_KEY, "Stripe key format",
     re.compile(r"(?<![A-Za-z0-9])sk_(?:test|live)_[A-Za-z0-9]{10,}")),
    (EntityType.JWT, "JWT format",
     re.compile(r"(?<![A-Za-z0-9])eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*")),
    (EntityType.DB_PASSWORD, "password in a database URI", DB_URI),
    (EntityType.EMAIL, "email address",
     re.compile(_EMAIL_START + _NOT_GIT_REMOTE + r"[\w.%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")),
    # Also matches /c/Users/ and /mnt/c/Users/, but not example.com/home/
    (EntityType.USERNAME, "username in a local path",
     re.compile(r"(?:(?<![\w.-])|(?<=/[a-zA-Z]))/(?:Users|home)/([^/\s\"'`\\:{}$<>]+)/")),
    # C:\Users\name, C:/Users/name and the escaped C:\\Users\\name
    (EntityType.USERNAME, "username in a Windows path",
     re.compile(r"(?<![A-Za-z0-9])[A-Z]:[\\/]+Users[\\/]+([^\\/\s\"'`:{}$%<>|?*]+)", re.IGNORECASE)),
    # Last, so a JWT or vendor key keeps its own type. The lookahead skips templates such as {token}
    (EntityType.GENERIC_SECRET, "authorization header credential",
     re.compile(r"Authorization:\s*(?:Bearer|Basic|Token)\s+(?!\$?[{(])([^\s\"'`,;)\]\\]+)", re.IGNORECASE)),
]

# --- Layer 2: keyword assignment for sensitive names, entropy for all others ---

# Names are compared as whole words, so author does not match auth
NAME_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")  # APIKey -> API, Key
SENSITIVE_WORDS = {
    "pass", "passwd", "password", "passwords", "pwd", "secret", "secrets", "token", "tokens",
    "auth", "authorization", "cred", "creds", "credential", "credentials", "apikey", "key", "keys",
}
# Joined names such as PGPASSWORD and dbpass
SENSITIVE_ENDINGS = ("password", "passwd", "pwd", "pass")
HARMLESS_WORDS = {"compass", "encompass", "bypass", "surpass", "trespass", "overpass", "underpass"}
# Next to "key", these mean a lookup key: sort_key, primaryKey
KEY_QUALIFIERS = {
    "sort", "primary", "foreign", "cache", "lookup", "index", "partition", "routing",
    "group", "order", "dict", "map", "item", "react", "join", "merge",
}
# As the last word, these describe a secret but do not hold one: password_error
METADATA_WORDS = {
    "error", "err", "msg", "message", "label", "prompt", "path", "file", "dir", "url", "uri",
    "host", "port", "env", "name", "field", "type", "len", "length", "count", "timeout", "ttl",
}
MIN_ASSIGNED_LENGTH = 6
# Must match the whole value, so a real secret that only contains "test" is still caught
PLACEHOLDER_VALUE = re.compile(
    r"changeme|password|secret|token|example|sample|placeholder|dummy|test|testing|none|null"
    r"|true|false|default|undefined|todo|redacted"
    r"|(?:your|my)_[a-z_]+|<[^<>]+>"
    r"|(.)\1*"  # one repeated character, such as ********
    r"|\$[a-z_]\w*|\$?\{[^{}]*\}",  # $DB_PASS, ${SECRET} or {token}, but not a $2b$12$ hash
    re.IGNORECASE)
AUTH_HEADER = re.compile(r"(?:Authorization:\s*)?(?:Bearer|Basic|Token)\s+(\S+)", re.IGNORECASE)
# An ordinary word, so "Token Expired!" is not a credential
PLAIN_WORD = re.compile(r"(?:[A-Z]?[a-z]+|[A-Z]+)(?:['-][A-Za-z]?[a-z]+)*[.,:;!?]*")
GIT_SHA = re.compile(r"[0-9a-f]{40}", re.IGNORECASE)
ALLOWLIST = [
    re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE),  # UUID
    re.compile(r"https?://.*", re.IGNORECASE),
    re.compile(r"git@[\w.-]+:[\w.-]+(?:/[\w.-]+)+"),  # git@host:owner/repo.git
    re.compile(r"(?:~|\.\.?|[A-Za-z]:)(?:[/\\]+[\w.@-]+)+[/\\]?"),  # ./a, ~/a, C:\a
    re.compile(r"(?:/[\w.@-]+){2,}/?"),  # /a/b
    re.compile(r"[\w.@-]+(?:/[\w.@-]+)+\.\w{1,5}"),  # a/b.py; needs an extension, base64 has slashes too
]
MIN_ENTROPY_LENGTH, MIN_ENTROPY, MIN_CLASSES = 20, 4.3, 3

# Optional prefix (f, rb), opening quote, content, same closing quote
STRING_LITERAL = re.compile(r"[A-Za-z]*(\"\"\"|'''|\"|'|`)(.*)\1", re.DOTALL)

# --- Layer 3: Presidio ---

PII_RULES = {
    "PERSON": (EntityType.PERSON, 0.6),
    "PHONE_NUMBER": (EntityType.PHONE, 0.4),
}
COMMENT_NOISE = re.compile(
    r"^[ \t]*(?:#+|/{2,}|/\*+|\*+(?!/))|\*+/|\b(?:TODO|FIXME|NOTE|HACK|XXX|BUG|WARN)\b:?",
    re.MULTILINE,
)

# Fixed rules have no real probability; these values only rank them for readers
REGEX_CONFIDENCE = 1.0
ASSIGNED_CONFIDENCE = 0.85
ENTROPY_CONFIDENCE = 0.8

PRIORITY = {layer: rank for rank, layer in enumerate(
    (DetectionLayer.CANARY, DetectionLayer.REGEX, DetectionLayer.ENTROPY, DetectionLayer.PRESIDIO))}


class Detector:
    """Runs every layer. Pass an analyzer to replace the shared Presidio one."""

    def __init__(self, canaries: Iterable[str] = (), spacy_model: str = DEFAULT_SPACY_MODEL,
                 analyzer: Any = None) -> None:
        self._canaries = [c for c in canaries if c.strip()]  # "" would match every text
        self._spacy_model = spacy_model
        self._analyzer = analyzer

    def detect(self, text: str, nodes: list[TargetNode]) -> list[Detection]:
        """Return non-overlapping detections sorted by position.

        Raises CanaryTripError if the text contains a configured canary.
        """
        self._check_canaries(text)
        found, uris = [], set()
        for node in nodes:
            uris.update(tuple(node.start_char + i for i in (*match.span(), *match.span(1)))
                        for match in DB_URI.finditer(node.text))
            found.extend(_regex_layer(node))
            if node.node_type == "string":
                found.extend(_string_layer(node))
            else:
                found.extend(self._presidio_layer(node))
        return _resolve_overlaps(_keep_uri_passwords_whole(found, uris), len(text))

    def _check_canaries(self, text: str) -> None:
        for canary in self._canaries:
            position = text.find(canary)
            if position >= 0:
                raise CanaryTripError(canary, f"character {position}")

    def _presidio_layer(self, node: TargetNode) -> Iterator[Detection]:
        # Replace noise with the same number of spaces, so offsets do not move
        clean = COMMENT_NOISE.sub(lambda m: " " * len(m.group()), node.text)
        if not clean.strip():
            return
        if self._analyzer is None:
            self._analyzer = _load_analyzer(self._spacy_model)
        for hit in self._analyzer.analyze(text=clean, language="en", entities=list(PII_RULES)):
            entity_type, minimum = PII_RULES[hit.entity_type]
            value = clean[hit.start:hit.end]
            start = hit.start + len(value) - len(value.lstrip())
            end = hit.start + len(value.rstrip())
            if hit.score >= minimum and start < end:
                yield _detection(node, start, end, entity_type, DetectionLayer.PRESIDIO,
                                 hit.score, f"Presidio {hit.entity_type}")


@lru_cache(maxsize=None)
def _load_analyzer(model: str) -> Any:
    """Load Presidio once per model. Imported here because the import takes seconds."""
    import spacy.util
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    # Presidio would download a missing model; the core must stay offline
    if not spacy.util.is_package(model):
        raise RuntimeError(f"spaCy model {model!r} is not installed. Run: python -m spacy download {model}")
    nlp_engine = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": model}],
    }).create_engine()
    return AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])


def _regex_layer(node: TargetNode) -> Iterator[Detection]:
    for entity_type, reason, pattern in REGEX_RULES:
        for match in pattern.finditer(node.text):
            start, end = match.span(pattern.groups)  # group 0 is the whole match
            token = node.text[start:end]
            if entity_type is EntityType.GENERIC_SECRET and not (_is_real_value(token) and _looks_random(token)):
                continue
            yield _detection(node, start, end, entity_type, DetectionLayer.REGEX, REGEX_CONFIDENCE, reason)


def _keep_uri_passwords_whole(found: list[Detection], uris: set[tuple[int, int, int, int]]) -> list[Detection]:
    """Drop findings inside a database URI that would split its password or hide the rest of it.

    In postgres://app:Winter#2026x@db.shop.internal, "2026x@db.shop.internal" looks like an email.
    """
    ordered = sorted(uris)  # (URI start, URI end, password start, password end)

    def keep(d: Detection) -> bool:
        i = bisect_right(ordered, d.start_char, key=lambda uri: uri[0]) - 1
        if d.entity_type is EntityType.DB_PASSWORD or i < 0 or d.end_char > ordered[i][1]:
            return True  # not inside a URI
        _, _, first, last = ordered[i]
        return d.layer is not DetectionLayer.PRESIDIO and (d.end_char <= first or d.start_char >= last)

    return [d for d in found if keep(d)]


def _string_layer(node: TargetNode) -> Iterator[Detection]:
    literal = STRING_LITERAL.fullmatch(node.text)
    if not literal:
        return
    value = literal.group(2)
    start, end = literal.span(2)
    sensitive = _is_sensitive(node.parent_var or "")

    if header := AUTH_HEADER.fullmatch(value):
        token = header.group(1)
        if _is_real_value(token) and (sensitive or _looks_random(token)):
            yield _detection(node, start + header.start(1), end, EntityType.GENERIC_SECRET,
                             DetectionLayer.ENTROPY, ASSIGNED_CONFIDENCE, "authorization header credential")
        return
    if re.search(r"\s", value) or any(p.fullmatch(value) for p in ALLOWLIST):
        return

    if sensitive:
        if not _is_real_value(value):
            return
        confidence, reason = ASSIGNED_CONFIDENCE, "assigned to a sensitive variable"
    else:
        if len(value) < MIN_ENTROPY_LENGTH or GIT_SHA.fullmatch(value):
            return
        entropy, classes = _entropy(value), _char_classes(value)
        if entropy < MIN_ENTROPY or classes < MIN_CLASSES:
            return
        confidence, reason = ENTROPY_CONFIDENCE, f"entropy {entropy:.2f}, {classes} character classes"
    yield _detection(node, start, end, EntityType.GENERIC_SECRET, DetectionLayer.ENTROPY,
                     confidence, reason)


def _is_sensitive(name: str) -> bool:
    """True if the name's words say it holds a secret, in snake_case or camelCase."""
    words = [w.lower() for w in NAME_WORD.findall(name)]
    if not words or words[-1] in METADATA_WORDS:
        return False
    for i, word in enumerate(words):
        if word in ("key", "keys") and KEY_QUALIFIERS.intersection(words[max(i - 1, 0):i + 2]):
            continue
        if word in SENSITIVE_WORDS or (word.endswith(SENSITIVE_ENDINGS) and word not in HARMLESS_WORDS):
            return True
    return False


def _is_real_value(value: str) -> bool:
    return len(value) >= MIN_ASSIGNED_LENGTH and not PLACEHOLDER_VALUE.fullmatch(value)


def _looks_random(token: str) -> bool:
    """False for ordinary words, as in "Basic authentication"."""
    return _char_classes(token) >= 2 and not PLAIN_WORD.fullmatch(token)


def _entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    return -sum(n / len(value) * log2(n / len(value)) for n in Counter(value).values())


def _char_classes(value: str) -> int:
    """Count how many of lowercase, uppercase, digit and symbol appear."""
    return len({"lower" if c.islower() else "upper" if c.isupper() else "digit" if c.isdigit() else "symbol"
                for c in value})


def _detection(node: TargetNode, start: int, end: int, entity_type: EntityType,
               layer: DetectionLayer, confidence: float, reason: str) -> Detection:
    """Build a Detection from offsets inside the node."""
    return Detection(entity_type, layer, node.start_char + start, node.start_char + end,
                     node.text[start:end], confidence, reason)


def _resolve_overlaps(found: list[Detection], text_length: int) -> list[Detection]:
    """Keep enclosing spans first, then the higher layer, the longer span, the higher confidence."""
    ranked, active = [], []
    for d in sorted(found, key=lambda d: (d.start_char, -d.end_char)):
        active = [a for a in active if a.end_char > d.start_char]
        # How many strictly longer spans contain this one; 0 means nothing encloses it
        depth = sum(a.end_char >= d.end_char and _length(a) > _length(d) for a in active)
        active.append(d)
        ranked.append(((depth, PRIORITY[d.layer], -_length(d), -d.confidence), d))

    taken = bytearray(text_length)
    kept = []
    for _, d in sorted(ranked, key=lambda pair: pair[0]):
        if not any(taken[d.start_char:d.end_char]):
            taken[d.start_char:d.end_char] = b"\x01" * _length(d)
            kept.append(d)
    return sorted(kept, key=lambda d: d.start_char)


def _length(d: Detection) -> int:
    return d.end_char - d.start_char
