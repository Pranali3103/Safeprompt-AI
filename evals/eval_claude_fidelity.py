"""Can Claude still fix bugs when SafePrompt hides the secrets? Compares three setups.

python evals/eval_claude_fidelity.py --dry-run    check the tasks and the grader; no network
python evals/eval_claude_fidelity.py --bedrock    run on Amazon Bedrock (billed; uses AWS_PROFILE and AWS_REGION)
python evals/eval_claude_fidelity.py              run on the Anthropic API (billed; needs ANTHROPIC_API_KEY)

Code from Claude runs in a subprocess with a time limit and without your credentials in its environment.
That is not a full sandbox.
"""
import argparse
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from src.adapters.scanning import scan_text
from src.core.detector import Detector
from src.core.restorer import Restorer
from src.core.vault import Vault

ARMS = {"unmasked": "Unmasked control", "masked": "Masked + basic prompt", "skill": "Masked + skill"}
SKILL = (ROOT / "skills/masked-code-debug/SKILL.md").read_text(encoding="utf-8").split("---\n", 2)[2]
PROMPT = ("This {language} file has a bug: {issue}\nFix the bug and change nothing else. "
          "Return the complete corrected file in one code block.\n\n```{language}\n{code}\n```")
# USD per million input and output tokens, platform.claude.com pricing page, 2026-12-29
PRICES = {"haiku-5-5": (0.10, 0.50), "sonnet-5-6": (2, 10)}
TAG = re.compile(r"<[A-Z][A-Z_]*_\d+>")
BLOCK = re.compile(r"^```[\w+-]*[ \t]*\n(.*?)^```", re.DOTALL | re.MULTILINE)


def load_tasks() -> list[dict]:
    tasks = json.loads((ROOT / "evals/dataset/buggy_tasks.json").read_text(encoding="utf-8"))["tasks"]
    return [{**t, "code": "\n".join(t["code"]) + "\n", "tests": "\n".join(t["tests"]) + "\n"} for t in tasks]


def run(command: list[str], folder: str) -> str:
    """Return "" on success, otherwise the end of the error output."""
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
    try:
        done = subprocess.run(command, cwd=folder, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=20)
    except subprocess.TimeoutExpired:
        return "timed out after 20 s"
    return "" if done.returncode == 0 else (done.stderr or done.stdout or f"exit code {done.returncode}")[-1500:]


def parse_error(language: str, code: str, folder: str) -> str:
    if language == "python":
        try:
            ast.parse(code)
        except SyntaxError as error:
            return str(error)
        return ""
    (Path(folder) / "check.js").write_text(code, encoding="utf-8")
    return run(["node", "--check", "check.js"], folder)


def grade(task: dict, reply: str, sent_code: str, vault: Vault) -> dict:
    """Check the tags in the reply, restore them, then parse the code and run the task's tests."""
    blocks = BLOCK.findall(reply)
    if not blocks:
        return {"parses": False, "tests_pass": False, "tags_kept": None, "trace": "no code block in the reply"}
    code = max(blocks, key=len)
    tags = set(TAG.findall(sent_code))
    kept = all(code.count(t) >= sent_code.count(t) for t in tags) and set(TAG.findall(code)) <= tags if tags else None
    code = Restorer(vault).restore(code).restored_text
    with tempfile.TemporaryDirectory() as folder:
        trace = parse_error(task["language"], code, folder)
        parses = not trace
        if parses:
            python = task["language"] == "python"
            name = "solution.py" if python else "solution.js"
            start = "" if python else 'const assert = require("node:assert");\n'
            (Path(folder) / name).write_text(f"{start}{code}\n{task['tests']}", encoding="utf-8")
            trace = run([sys.executable, "-I", name] if python else ["node", name], folder)
    return {"parses": parses, "tests_pass": parses and not trace, "tags_kept": kept, "trace": trace}


def mask(task: dict, detector: Detector) -> tuple[str, Vault]:
    vault = Vault()
    return vault.redact(task["code"], scan_text(task["code"], detector)).sanitized_text, vault


def dry_run(tasks: list[dict], detector: Detector) -> bool:
    """Every task must fail before the fix, pass after it (also when masked), and hide its secrets."""
    good = True
    for task in tasks:
        fence = lambda code: f"```\n{code}```"
        fix = lambda code: code.replace(task["fix"]["old"], task["fix"]["new"])
        masked, vault = mask(task, detector)
        before = grade(task, fence(task["code"]), task["code"], Vault())
        after = grade(task, fence(fix(task["code"])), task["code"], Vault())
        restored = grade(task, fence(fix(masked)), masked, vault)
        renamed = grade(task, fence(TAG.sub("<HIDDEN>", fix(masked))), masked, vault)
        checks = {"buggy code parses": before["parses"], "buggy code fails": not before["tests_pass"],
                  "fix passes": after["tests_pass"], # One task documents a false positive: the masked string contains the bug itself
                  "masked fix passes": restored["tests_pass"] != task.get("masking_hides_bug", False),
                  "renamed tags are noticed": renamed["tags_kept"] is False,
                  "secrets hidden": not any(s in masked for s in task["secrets"])}
        failed = [name for name, passed in checks.items() if not passed]
        good &= not failed
        print(f"{'ok  ' if not failed else 'FAIL'} {task['id']}: {len(set(TAG.findall(masked)))} tags {failed or ''}")
        if failed:
            print(after["trace"], restored["trace"], masked, sep="\n")
    return good


def run_live(tasks: list[dict], detector: Detector, model: str, bedrock: bool) -> list[dict]:
    import anthropic
    options = {"timeout": 60, "max_retries": 5}
    if bedrock:
        client = anthropic.AnthropicBedrock(aws_profile=os.environ.get("AWS_PROFILE"), **options)
    else:
        client = anthropic.Anthropic(**options)
    price = next((p for name, p in PRICES.items() if name in model), None)
    regional = 1.1 if bedrock and not model.startswith("global.") else 1  # Bedrock regional endpoints cost 10% more

    def one(job: tuple) -> dict:
        task, arm, code, vault = job
        row = {"task": task["id"], "language": task["language"], "arm": arm}
        prompt = PROMPT.format(language=task["language"], issue=task["issue"], code=code.rstrip("\n"))
        system = {"system": SKILL} if arm == "skill" else {}
        start = time.perf_counter()
        try:
            reply = client.messages.create(model=model, max_tokens=4000, messages=[{"role": "user", "content": prompt}], **system)
        except anthropic.APIError as error:
            return row | {"api_error": type(error).__name__}
        latency = round((time.perf_counter() - start) * 1000)
        text = "".join(b.text for b in reply.content if b.type == "text")
        used = reply.usage
        cost = regional * (used.input_tokens * price[0] + used.output_tokens * price[1]) / 1e6 if price else None
        return row | grade(task, text, code, vault) | {
            "latency_ms": latency, "input_tokens": used.input_tokens, "output_tokens": used.output_tokens,
            "cost_usd": cost, "stop_reason": reply.stop_reason, "reply": text}

    jobs = []
    for task in tasks:
        masked, vault = mask(task, detector)
        jobs += [(task, arm, task["code"] if arm == "unmasked" else masked, vault) for arm in ARMS]
    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(one, jobs))


def summary(model: str, rows: list[dict]) -> str:
    out = ["# Bug-fixing results", "", f"[Back to the README](../../README.md). Generated by `python evals/eval_claude_fidelity.py`. Model: `{model}`. "
           "One run per task and setup, so a difference of one or two tasks can be chance.", "",
           "| Setup | Code parses | Tests pass | All tags kept | Median latency (ms) | Input tokens | Output tokens | Estimated cost (USD) |",
           "|---|---|---|---|---|---|---|---|"]
    for arm, name in ARMS.items():
        done = [r for r in rows if r["arm"] == arm and "api_error" not in r]
        if not done:
            out.append(f"| {name} | no answers | | | | | | |")
            continue
        count = lambda key: f"{sum(bool(r[key]) for r in done)}/{len(done)}"
        costs = [r["cost_usd"] for r in done]
        out.append(f"| {name} | {count('parses')} | {count('tests_pass')} | {'n/a' if arm == 'unmasked' else count('tags_kept')} | "
                   f"{sorted(r['latency_ms'] for r in done)[len(done) // 2]} | {sum(r['input_tokens'] for r in done)} | "
                   f"{sum(r['output_tokens'] for r in done)} | {'n/a' if None in costs else f'{sum(costs):.4f}'} |")
    out += ["", "## Failures", ""]
    failures = [r for r in rows if "api_error" in r or not r["tests_pass"] or r["tags_kept"] is False]
    for r in failures:
        reason = r.get("api_error") or r["trace"].strip() or "tests pass, but a tag was changed, removed or added"
        out += [f"### {r['task']}: {ARMS[r['arm']]}", "", "```text", reason, "```", ""]
    return "\n".join(out if failures else out + ["None."]).rstrip() + "\n"


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--bedrock", action="store_true")
    parser.add_argument("--model", help="default: Claude Haiku 5.5")
    args = parser.parse_args()
    tasks, detector = load_tasks(), Detector()
    if args.dry_run:
        sys.exit(0 if dry_run(tasks, detector) else 1)
    model = args.model or ("us.anthropic.claude-haiku-5-5" if args.bedrock else "claude-haiku-5-5")
    rows = run_live(tasks, detector, model, args.bedrock)
    folder = ROOT / "evals/results"
    folder.mkdir(exist_ok=True)
    (folder / "fidelity_results.json").write_text(json.dumps({"model": model, "runs": rows}, indent=2) + "\n", encoding="utf-8")
    (folder / "fidelity_summary.md").write_text(summary(model, rows), encoding="utf-8")
    print(summary(model, rows))


if __name__ == "__main__":
    main()
