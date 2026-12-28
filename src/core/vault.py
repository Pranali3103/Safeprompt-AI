"""Keep the placeholder-to-secret mapping in RAM only. Nothing here writes to disk or logs."""
from collections import Counter
from time import perf_counter
from typing import Optional

from src.core.models import Detection, EntityType, RedactionResult


class Vault:
    """Holds the secrets of one request or session."""

    def __init__(self) -> None:
        self._originals: dict[str, str] = {}  # placeholder -> secret
        self._placeholders: dict[str, str] = {}  # secret -> placeholder
        self._counts: Counter = Counter()

    def redact(self, text: str, detections: list[Detection], language: str = "text",
               started_at: Optional[float] = None) -> RedactionResult:
        """Replace each detection with a placeholder.

        Pass a perf_counter() value as started_at to include parsing and detection in latency_ms.
        """
        started_at = perf_counter() if started_at is None else started_at
        detections = sorted(detections, key=lambda d: d.start_char)
        parts, used, cursor = [], {}, 0
        for d in detections:
            # A wrong span would leak part of a secret, so stop instead
            if d.start_char < cursor or text[d.start_char:d.end_char] != d.value:
                raise ValueError(f"detection at {d.start_char}..{d.end_char} overlaps or does not match the text")
            placeholder = self._placeholder_for(d.entity_type, d.value, text)
            used[placeholder] = d.value
            parts += [text[cursor:d.start_char], placeholder]
            cursor = d.end_char
        parts.append(text[cursor:])
        return RedactionResult("".join(parts), detections, used, language,
                               (perf_counter() - started_at) * 1000)

    def get_original(self, placeholder: str) -> Optional[str]:
        """Return the secret behind a placeholder, or None if it is unknown."""
        return self._originals.get(placeholder)

    def clear(self) -> None:
        """Forget every secret. Numbering continues, so an old placeholder never gets a new secret."""
        self._originals.clear()
        self._placeholders.clear()

    def _placeholder_for(self, entity_type: EntityType, value: str, text: str) -> str:
        if value in self._placeholders:
            return self._placeholders[value]
        while True:
            self._counts[entity_type] += 1
            placeholder = f"<{entity_type.value}_{self._counts[entity_type]}>"
            if placeholder not in text:  # the user may have typed this exact tag
                break
        self._originals[placeholder] = value
        self._placeholders[value] = placeholder
        return placeholder
