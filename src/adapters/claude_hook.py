"""Claude Code hook: block a prompt or tool call that contains a secret.

Reads the hook JSON from stdin. UserPromptSubmit scans `prompt`; PreToolUse scans every string in
`tool_input`. Other events are ignored.

Blocking rule:
- Blocks on a canary, AWS_KEY, ANTHROPIC_KEY, STRIPE_KEY, JWT, DB_PASSWORD, GENERIC_SECRET or EMAIL.
- Never blocks on USERNAME, so C:\\Users\\dev\\app.py is fine, nor on PERSON or PHONE, which are
  guesses. Presidio is therefore not loaded, which keeps the hook fast. The proxy masks all of them.

Exit codes: 0 allows, 2 blocks. It fails closed: malformed or empty input, or an error while
scanning, exits 2. A valid {} exits 0.
"""
import json
import sys

BLOCKING = {"AWS_KEY", "ANTHROPIC_KEY", "STRIPE_KEY", "JWT", "DB_PASSWORD", "GENERIC_SECRET", "EMAIL"}


class _NoPresidio:
    """Stands in for the Presidio analyzer; its entity types never block."""

    def analyze(self, **_) -> list:
        return []


def _check(event: dict) -> list[str]:
    """Return one line per field that must be blocked."""
    name = event.get("hook_event_name")
    if name == "UserPromptSubmit":
        fields = {"prompt": event.get("prompt")}
    elif name == "PreToolUse":
        tool_input = event.get("tool_input")
        fields = ({f"tool_input.{key}": value for key, value in tool_input.items()}
                  if isinstance(tool_input, dict) else {"tool_input": tool_input})
    else:
        return []

    # Imported here so that a missing package is caught in main() and blocks
    from src.adapters.scanning import iter_strings, load_canaries, scan_text, summarize
    from src.core.detector import Detector
    from src.core.models import CanaryTripError

    detector = Detector(canaries=load_canaries(), analyzer=_NoPresidio())
    problems = []
    for field, value in fields.items():
        try:
            found = [d for text in iter_strings(value) for d in scan_text(text, detector)
                     if d.entity_type.value in BLOCKING]
        except CanaryTripError:
            problems.append(f"{name} {field}: 1 x CANARY (CANARY)")
            continue
        if found:
            problems.append(f"{name} {field}: {summarize(found)}")
    return problems


def main() -> int:
    try:
        event = json.loads(sys.stdin.buffer.read())
        if not isinstance(event, dict):
            raise ValueError
    except (ValueError, RecursionError):
        print("SafePrompt: blocked, the hook input is not a JSON object", file=sys.stderr)
        return 2
    try:
        problems = _check(event)
    except Exception as exc:  # the exception text could quote the prompt
        print(f"SafePrompt: blocked, the scan failed ({type(exc).__name__})", file=sys.stderr)
        return 2
    if problems:
        print("SafePrompt: blocked, sensitive data found", *problems, sep="\n  ", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
