"""Put real values back into a response, even when a placeholder is split across chunks."""
import re

from src.core.models import RestoreResult
from src.core.vault import Vault

PLACEHOLDER = re.compile(r"<[A-Z_]+_[0-9]+>")
# Text from "<" onward that could still become a placeholder
PARTIAL = re.compile(r"<(?:[A-Z_]+(?:(?<=[A-Z_]_)[0-9]+)?)?")


class Restorer:
    """Call feed() for each chunk, then flush() once at the end of the stream."""

    def __init__(self, vault: Vault) -> None:
        self._vault = vault
        self._reset()

    def feed(self, chunk: str) -> str:
        """Return the text that is safe to send now; hold back a possible partial placeholder."""
        data = self._tail + chunk
        cut = data.rfind("<")
        if cut < 0 or not PARTIAL.fullmatch(data, cut):
            cut = len(data)
        self._tail = data[cut:]
        return PLACEHOLDER.sub(self._replace, data[:cut])

    def flush(self) -> RestoreResult:
        """End the stream. restored_text is only the held-back tail; the counts cover the whole stream."""
        result = RestoreResult(self._tail, self._restored_count, self._unmatched)
        self._reset()
        return result

    def restore(self, text: str) -> RestoreResult:
        """Restore a complete text without touching a stream in progress."""
        restorer = Restorer(self._vault)
        restored = restorer.feed(text)
        result = restorer.flush()
        result.restored_text = restored + result.restored_text
        return result

    def _reset(self) -> None:
        self._tail = ""
        self._restored_count = 0
        self._unmatched: list[str] = []

    def _replace(self, match: re.Match) -> str:
        placeholder = match.group()
        original = self._vault.get_original(placeholder)
        if original is None:
            if placeholder not in self._unmatched:
                self._unmatched.append(placeholder)
            return placeholder
        self._restored_count += 1
        return original
