"""Offline ablation benchmark: detection quality, speed and memory of three configurations.

python evals/eval_detection.py    writes evals/results/detection_results.json and detection_summary.md
"""
import json
import platform
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from src.adapters.scanning import scan_text
from src.core.detector import Detector
from src.core.models import CanaryTripError, TargetNode
from src.core.parser import parse

CONFIGS = {"regex": "Regex-only", "entropy": "Regex + Entropy", "hybrid": "Full Hybrid"}
SPLITS = ("dev", "held_out")
CANARIES = ["SAFEPROMPT-CANARY-0001", "SAFEPROMPT-CANARY-0002"]
MARK = re.compile(r"\[\[([A-Z_]+)\|(.*?)\]\]")
CASE_REPEATS = 20
SCALING_RUNS = {"small": 100, "medium": 30, "large": 5}


class NoPresidio:
    def analyze(self, **_):
        return []


def make_scanner(config: str):
    if config == "hybrid":
        detector = Detector(CANARIES)
        return lambda text: scan_text(text, detector)  # what the proxy, hook and CLI run
    detector = Detector(CANARIES, analyzer=NoPresidio())
    if config == "regex":  # one unquoted "string" node reaches the regex layer only
        return lambda text: detector.detect(text, [TargetNode("string", 0, len(text), text)])
    return lambda text: detector.detect(text, parse(text, "none"))  # quoted assignments by regex, no syntax tree


def unmark(marked: str) -> tuple[str, set]:
    """Remove the marks and return the text with its labels as (type, start, end)."""
    text, labels, cursor = "", set(), 0
    for match in MARK.finditer(marked):
        text += marked[cursor:match.start()]
        labels.add((match[1], len(text), len(text) + len(match[2])))
        text += match[2]
        cursor = match.end()
    return text + marked[cursor:], labels


def percentile(values: list[float], percent: int) -> float:
    """Nearest-rank percentile."""
    return round(sorted(values)[max(0, -(-len(values) * percent // 100) - 1)], 2)


def timed(scan, text: str, repeats: int) -> list[float]:
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        try:
            scan(text)
        except CanaryTripError:
            pass
        times.append((time.perf_counter() - start) * 1000)
    return times


def metrics(tp: int, fp: int, fn: int) -> dict:
    return {"tp": tp, "fp": fp, "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None}


def evaluate(split: str, scan) -> dict:
    """A detection is correct only if its type, start and end all match the label."""
    data = json.loads((ROOT / f"evals/dataset/{split}.json").read_text(encoding="utf-8"))
    tp, fp, fn, times, errors = Counter(), Counter(), Counter(), [], []
    traps = traps_hit = canaries = blocked = wrongly_blocked = 0
    names = {"indian": [0, 0], "other": [0, 0]}  # found, total
    for case in data["cases"]:
        text, marks = unmark(case["text"])
        times += timed(scan, text, CASE_REPEATS)
        is_canary = case.get("canary", False)
        canaries += is_canary
        try:
            found = {(d.entity_type.value, d.start_char, d.end_char) for d in scan(text)}
        except CanaryTripError:
            blocked += is_canary
            wrongly_blocked += not is_canary
            continue
        labels = {m for m in marks if m[0] != "TRAP"}
        for _, start, end in marks - labels:
            traps += 1
            traps_hit += any(s < end and start < e for _, s, e in found)
        tp.update(t for t, *_ in labels & found)
        fp.update(t for t, *_ in found - labels)
        fn.update(t for t, *_ in labels - found)
        for label in labels:
            if label[0] == "PERSON":
                group = names["indian" if text[label[1]:label[2]] in data["indian_names"] else "other"]
                group[0] += label in found
                group[1] += 1
        if labels != found:
            errors.append({"case": case["id"], "missed": sorted(f"{t}: {text[s:e]}" for t, s, e in labels - found),
                           "extra": sorted(f"{t}: {text[s:e]}" for t, s, e in found - labels)})
    return {"overall": metrics(tp.total(), fp.total(), fn.total()),
            "per_type": {t: metrics(tp[t], fp[t], fn[t]) for t in sorted({*tp, *fp, *fn})},
            "traps": {"flagged": traps_hit, "total": traps, "false_positive_rate": traps_hit / traps},
            "canary": {"blocked": blocked, "total": canaries, "wrongly_blocked": wrongly_blocked},
            "person_recall": names, "p50_ms": percentile(times, 50), "p95_ms": percentile(times, 95),
            "timed_calls": len(times), "errors": errors}


def payloads() -> dict[str, str]:
    """The same synthetic texts on every run."""
    small = ('Why does this fail with a timeout?\n\nconn = connect("postgres://app:Winter2026x@db.shop.internal:5432/orders")\n'
             "rows = conn.execute(query)\n\nIt worked yesterday. Ask ops.team@example.com if you need the logs.\n")
    block = ('def load_orders_{0}(customer_id, limit=50):\n    """Return the latest orders."""\n'
             '    # Skip cancelled orders\n    query = "SELECT id, total FROM orders WHERE customer = %s"\n'
             "    rows = db.fetch(query, (customer_id, limit))\n    result = []\n    for row in rows:\n"
             '        if row["status"] != "cancelled":\n            result.append(row)\n    return result\n\n\n')
    medium = 'import db\n\nDB_PASS = "hunter2!x"\n\n' + "".join(block.format(i) for i in range(12))
    lines = ["INFO request handled path=/v1/orders/{0} status=200 ms={1}", "WARN slow query on orders took {1} ms",
             "INFO login ok user=user{0}@example.com", "DEBUG cache hit key=order:{0}",
             "ERROR upstream timeout after {1} ms, retrying"]
    large = "".join(f"2026-01-12 09:{i // 60 % 60:02}:{i % 60:02} " + lines[i % 5].format(i, i * 7 % 900) + "\n"
                    for i in range(3000))
    return {"small": small, "medium": medium, "large": large}


def memory_mb() -> dict:
    info = psutil.Process().memory_info()
    peak = getattr(info, "peak_wset", None)  # Windows only
    return {"current": round(info.rss / 2**20), "peak": round(peak / 2**20) if peak else None}


def run_config(config: str) -> dict:
    """Runs in its own process, so memory from one configuration does not count for another."""
    scan = make_scanner(config)
    start = time.perf_counter()
    scan("# Warm up: load the models\nx = 1\n")
    result = {"warm_up_ms": round((time.perf_counter() - start) * 1000)}
    result |= {split: evaluate(split, scan) for split in SPLITS}
    result["rss_mb"] = memory_mb()  # before the large log
    result["scaling"] = {}
    for size, text in payloads().items():
        times = timed(scan, text, SCALING_RUNS[size])
        result["scaling"][size] = {"chars": len(text), "lines": text.count("\n"), "runs": len(times),
                                   "p50_ms": percentile(times, 50), "p95_ms": percentile(times, 95)}
    result["rss_mb_after_large_log"] = memory_mb()
    return result


def show(value) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def summary(results: dict) -> str:
    configs = results["configs"]
    out = ["# Detection results", "", "[Back to the README](../../README.md). Generated by `python evals/eval_detection.py`. All data is synthetic.", "",
           "| Split | Configuration | Precision | Recall | F1 | FPR (traps) | Canary blocked | p50 (ms) | p95 (ms) | RSS now / peak (MB) |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for split in SPLITS:
        for key, name in CONFIGS.items():
            r, rss = configs[key][split], configs[key]["rss_mb"]
            o, t, c = r["overall"], r["traps"], r["canary"]
            out.append(f"| {split} | {name} | {show(o['precision'])} | {show(o['recall'])} | {show(o['f1'])} | "
                       f"{t['flagged']}/{t['total']} ({t['false_positive_rate']:.0%}) | {c['blocked']}/{c['total']} | "
                       f"{r['p50_ms']} | {r['p95_ms']} | {rss['current']} / {rss['peak'] or 'n/a'} |")
    out += ["", "## Full Hybrid by type, both splits", "", "| Type | Labels | Precision | Recall | F1 |", "|---|---|---|---|---|"]
    parts = [configs["hybrid"][s]["per_type"] for s in SPLITS]
    for name in sorted({t for p in parts for t in p}):
        m = metrics(*(sum(p[name][k] for p in parts if name in p) for k in ("tp", "fp", "fn")))
        out.append(f"| {name} | {m['tp'] + m['fn']} | {show(m['precision'])} | {show(m['recall'])} | {show(m['f1'])} |")
    out += ["", "| Names (Full Hybrid) | Found |", "|---|---|"]
    for group in ("indian", "other"):
        found, total = (sum(configs["hybrid"][s]["person_recall"][group][i] for s in SPLITS) for i in (0, 1))
        out.append(f"| {group.title()} | {found}/{total} |")
    out += ["", "## Speed by input size", "", "| Input | Configuration | Lines | Runs | p50 (ms) | p95 (ms) |", "|---|---|---|---|---|---|"]
    for size in SCALING_RUNS:
        for key, name in CONFIGS.items():
            m = configs[key]["scaling"][size]
            out.append(f"| {size} ({m['chars']} characters) | {name} | {m['lines']} | {m['runs']} | {m['p50_ms']} | {m['p95_ms']} |")
    out += ["", "## Errors of the Full Hybrid", ""]
    for split in SPLITS:
        for e in configs["hybrid"][split]["errors"]:
            out.append(f"- {split} `{e['case']}`: missed {e['missed'] or 'nothing'}, extra {e['extra'] or 'nothing'}")
    return "\n".join(out) + "\n"


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) == 3 and sys.argv[1] == "--config":
        print(json.dumps(run_config(sys.argv[2])))
        return
    results = {"environment": {"python": platform.python_version(), "system": platform.platform(),
                               "cpu": platform.processor()}, "configs": {}}
    for config in CONFIGS:  # one at a time, so they do not slow each other down
        done = subprocess.run([sys.executable, __file__, "--config", config], capture_output=True, encoding="utf-8")
        if done.returncode:
            sys.exit(done.stderr)
        results["configs"][config] = json.loads(done.stdout)
    folder = ROOT / "evals/results"
    folder.mkdir(exist_ok=True)
    (folder / "detection_results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (folder / "detection_summary.md").write_text(summary(results), encoding="utf-8")
    print(summary(results))


if __name__ == "__main__":
    main()
