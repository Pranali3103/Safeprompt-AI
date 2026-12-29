"""Helpers shared by the proxy, the hook and the CLI. Nothing here returns or prints a secret."""
import os
import re
from collections import Counter
from dataclasses import replace
from typing import Any, Iterator, Optional, Sequence

from src.core.detector import Detector
from src.core.models import Detection, TargetNode
from src.core.parser import parse

# ```lang, the code, then a closing fence or the end of the text
FENCE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*([\w+-]*)[^\n`]*\n(.*?)(?:^[ \t]*\1[`~]*[ \t]*\r?$|\Z)",
                   re.MULTILINE | re.DOTALL)
FENCE_LANGUAGES = {"py": "python", "python": "python", "js": "javascript", "javascript": "javascript",
                   "ts": "typescript", "typescript": "typescript"}
# Claude Code's Read tool numbers lines as "1<tab>code" or "     1→code"
LINE_NUMBER = re.compile(r"^[ \t]*\d+[\t→]", re.MULTILINE)
NUMBERED_LINES = re.compile(r"(?:^[ \t]*\d+[\t→][^\n]*(?:\n|\Z))+", re.MULTILINE)
MAX_UNWRAP = 3  # a fence inside a numbered file, or the reverse

# Clean text, the original offset of each of its characters, and its language
Part = tuple[str, Sequence[int], Optional[str]]


def load_canaries(value: Optional[str] = None) -> list[str]:
    """Split a comma-separated list; without one, use SAFEPROMPT_CANARIES."""
    value = os.environ.get("SAFEPROMPT_CANARIES", "") if value is None else value
    return [c.strip() for c in value.split(",") if c.strip()]


def iter_strings(value: Any) -> Iterator[str]:
    """Yield every string in decoded JSON, including dictionary keys."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def scan_text(text: str, detector: Detector, language: Optional[str] = None,
              unwrap: int = MAX_UNWRAP) -> list[Detection]:
    """Detect like the core, but also look inside code fences and line-numbered files.

    Offsets refer to text. Raises CanaryTripError if the text contains a canary.
    """
    nodes = parse(text, language)
    wrapped = _wrapped_parts(text, nodes) if unwrap else []
    if not wrapped:
        return detector.detect(text, nodes + _gaps(text, nodes))

    detector.detect(text, [])  # no nodes: checks canaries in the whole text
    found, cursor = [], 0
    for start, end, part in [*wrapped, (len(text), len(text), None)]:
        prose = text[cursor:start]
        if prose.strip():
            found += _map_back(text, scan_text(prose, detector, unwrap=0), range(cursor, start))
        if part:
            clean, offsets, part_language = part
            found += _map_back(text, scan_text(clean, detector, part_language, unwrap - 1), offsets)
        cursor = end
    return found


def _wrapped_parts(text: str, nodes: list[TargetNode]) -> list[tuple[int, int, Part]]:
    """Find fences and numbered lines as (start, end, part), in order and without overlaps."""
    found = [(m.start(3), m.end(3), (m.group(3), range(*m.span(3)), FENCE_LANGUAGES.get(m.group(2).lower())))
             for m in FENCE.finditer(text)]
    for run in NUMBERED_LINES.finditer(text):
        offsets: list[int] = []
        cursor = run.start()
        for number in LINE_NUMBER.finditer(text, *run.span()):
            offsets.extend(range(cursor, number.start()))
            cursor = number.end()
        offsets.extend(range(cursor, run.end()))
        found.append((run.start(), run.end(), ("".join(text[i] for i in offsets), offsets, None)))

    # A fence in a docstring or comment is part of valid code; splitting there would break parsing.
    # Backticks do not count, because a Markdown fence can also be read as JavaScript templates.
    code = [n for n in nodes if n.node_type != "text" and not n.text.startswith("`")]
    if any(n.start_char <= start < n.end_char for start, _, _ in found for n in code):
        return []
    result, cursor = [], 0
    for item in sorted(found, key=lambda item: item[0]):
        if item[0] >= cursor:
            result.append(item)
            cursor = item[1]
    return result


def _gaps(text: str, nodes: list[TargetNode]) -> list[TargetNode]:
    """Return the code between strings and comments, so an unquoted AKIA... key is still caught.

    The "string" type runs the regex layer only: a gap is not a quoted literal, and Presidio skips it.
    """
    if nodes and nodes[0].node_type == "text":  # already covers everything
        return []
    gaps, cursor = [], 0
    for start, end in [*((n.start_char, n.end_char) for n in nodes), (len(text), len(text))]:
        if text[cursor:start].strip():
            gaps.append(TargetNode("string", cursor, start, text[cursor:start]))
        cursor = end
    return gaps


def _map_back(text: str, detections: list[Detection], offsets: Sequence[int]) -> Iterator[Detection]:
    """Translate offsets. A value that crosses a line number is split, so the number stays."""
    for d in detections:
        start = d.start_char
        for i in range(d.start_char + 1, d.end_char + 1):
            if i < d.end_char and offsets[i] == offsets[i - 1] + 1:
                continue
            first, value = offsets[start], text[offsets[start]:offsets[i - 1] + 1].rstrip()
            if value:
                yield replace(d, start_char=first, end_char=first + len(value), value=value)
            start = i


def summarize(detections: list[Detection]) -> str:
    """Describe detections by type, layer and count only."""
    counts = Counter((d.entity_type.value, d.layer.value) for d in detections)
    return ", ".join(f"{count} x {entity} ({layer})" for (entity, layer), count in counts.items())
