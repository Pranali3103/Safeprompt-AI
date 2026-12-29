"""Typed contracts shared by the core engine. Standard library only."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class EntityType(str, Enum):
    AWS_KEY = "AWS_KEY"
    ANTHROPIC_KEY = "ANTHROPIC_KEY"
    STRIPE_KEY = "STRIPE_KEY"
    JWT = "JWT"
    DB_PASSWORD = "DB_PASSWORD"
    GENERIC_SECRET = "GENERIC_SECRET"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    PERSON = "PERSON"
    USERNAME = "USERNAME"
    CANARY = "CANARY"


class DetectionLayer(str, Enum):
    CANARY = "CANARY"
    REGEX = "REGEX"
    ENTROPY = "ENTROPY"
    PRESIDIO = "PRESIDIO"


# Fields holding raw secrets use repr=False so printing or logging an object cannot leak them.


@dataclass(frozen=True)
class TargetNode:
    """A piece of source text to scan. Offsets are characters, end exclusive."""
    node_type: str  # "string" | "comment" | "text"
    start_char: int
    end_char: int
    text: str = field(repr=False)
    parent_var: Optional[str] = None


@dataclass(frozen=True)
class Detection:
    """One sensitive value found. Offsets are characters, end exclusive."""
    entity_type: EntityType
    layer: DetectionLayer
    start_char: int
    end_char: int
    value: str = field(repr=False)
    confidence: float
    reason: str


@dataclass
class RedactionResult:
    sanitized_text: str
    detections: list[Detection]
    placeholder_map: dict[str, str] = field(repr=False)  # placeholder -> original value
    language: str
    latency_ms: float


@dataclass
class RestoreResult:
    restored_text: str = field(repr=False)
    restored_count: int
    unmatched_placeholders: list[str]


class CanaryTripError(Exception):
    """Raised when a honeytoken is found. The message leaves out the token and its context."""

    def __init__(self, canary_value: str, context: str) -> None:
        super().__init__("Canary token detected; request aborted")
        self.canary_value = canary_value
        self.context = context


def build_byte_to_char_map(text: str) -> list[int]:
    """Map every UTF-8 byte offset in text to a character offset.

    Every byte of a multi-byte character maps to that character's index. One extra
    entry at the end maps the total byte length to len(text), so exclusive end
    offsets work. Build it once when converting many offsets from the same text.
    """
    mapping = [i for i, char in enumerate(text) for _ in char.encode("utf-8")]
    mapping.append(len(text))
    return mapping


def byte_offset_to_char_offset(text: str, byte_offset: int) -> int:
    """Convert one UTF-8 byte offset to a character offset.

    An offset inside a multi-byte character rounds down to that character's start.
    Raises ValueError if the offset is negative or past the end of the text.
    """
    data = text.encode("utf-8")
    if not 0 <= byte_offset <= len(data):
        raise ValueError(f"byte offset {byte_offset} is outside 0..{len(data)}")
    return len(data[:byte_offset].decode("utf-8", errors="ignore"))
