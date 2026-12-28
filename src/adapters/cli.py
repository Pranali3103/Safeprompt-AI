"""Command line: `safeprompt scan <file>` and `safeprompt redact <file>`; `-` reads stdin.

Exit codes: 0 clean or redacted, 1 detections found (scan only), 2 canary, 3 file or scan error.
"""
import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from src.adapters.scanning import load_canaries
from src.core.detector import Detector
from src.core.models import CanaryTripError, Detection
from src.core.parser import parse
from src.core.vault import Vault

LANGUAGES = {".py": "python", ".pyi": "python", ".js": "javascript", ".jsx": "javascript",
             ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".mts": "typescript",
             ".cts": "typescript", ".tsx": "typescript"}


def _report(text: str, detections: list[Detection]) -> list[dict]:
    return [{"line": text.count("\n", 0, d.start_char) + 1, "start_char": d.start_char, "end_char": d.end_char,
             "entity_type": d.entity_type.value, "layer": d.layer.value, "confidence": round(d.confidence, 2)}
            for d in detections]


def _print_scan(name: str, rows: list[dict], canary: bool, as_json: bool) -> None:
    if as_json:
        print(json.dumps({"file": name, "canary": canary, "detections": rows}, indent=2))
    elif canary:
        print(f"{name}: canary token detected")
    elif not rows:
        print(f"{name}: clean")
    else:
        print(f"{name}: {len(rows)} detection(s)")
        for r in rows:
            print(f"  line {r['line']:<5} {r['entity_type']:<15} {r['layer']:<9} {r['confidence']:.2f}")


def main(argv: Optional[list[str]] = None) -> int:
    cli = argparse.ArgumentParser(prog="safeprompt", description="Find or mask secrets and personal data locally")
    commands = cli.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="report what would be masked")
    redact = commands.add_parser("redact", help="print the text with secrets masked")
    for command in (scan, redact):
        command.add_argument("file", help="path, or - for stdin")
        command.add_argument("--canaries", help="comma-separated; default: SAFEPROMPT_CANARIES")
    scan.add_argument("--json", action="store_true", help="structured output")
    redact.add_argument("-o", "--output", help="write here instead of stdout")
    args = cli.parse_args(argv)

    try:
        # Bytes keep line endings exact and avoid the Windows console encoding
        raw = sys.stdin.buffer.read() if args.file == "-" else Path(args.file).read_bytes()
        text = raw.decode("utf-8")
        detector = Detector(canaries=load_canaries(args.canaries))
        detections = detector.detect(text, parse(text, LANGUAGES.get(Path(args.file).suffix.lower())))
        if args.command == "scan":
            _print_scan(args.file, _report(text, detections), False, args.json)
            return 1 if detections else 0

        vault = Vault()
        try:
            masked = vault.redact(text, detections).sanitized_text.encode("utf-8")
        finally:
            vault.clear()
        if args.output:
            Path(args.output).write_bytes(masked)
        else:
            sys.stdout.buffer.write(masked)
            sys.stdout.buffer.flush()
        return 0
    except CanaryTripError:
        if args.command == "scan":
            _print_scan(args.file, [], True, args.json)
        else:
            print("safeprompt: canary token detected; nothing was written", file=sys.stderr)
        return 2
    except Exception as exc:  # the exception text could quote the file
        print(f"safeprompt: could not process the file ({type(exc).__name__})", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
