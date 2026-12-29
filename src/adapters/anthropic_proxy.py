"""Local proxy for the Anthropic Messages API: mask the request, restore the response.

Run it with `python -m src.adapters.anthropic_proxy`, adding --mock to try it without an API key,
then set ANTHROPIC_BASE_URL=http://127.0.0.1:8000.

Masked: `system`, message text, tool results and tool inputs. Other blocks (image, document,
thinking) are forwarded unchanged, but every string is still checked for canaries.
Added: a short note at the end of `system` that explains the tags, unless --no-tag-hint is set.
Restored: answer text and, unless --no-restore-tool-inputs is set, the inputs of tool calls, so
tools on this machine get real paths and values. A streamed tool input is sent once it is complete.
If anything goes wrong while scanning, the request is refused and nothing is sent.
"""
import argparse
import json
import os
import re
import sys
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any, AsyncIterator, Iterable, Iterator, Optional

import httpx
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response, StreamingResponse

from src.adapters.scanning import iter_strings, load_canaries, scan_text
from src.core.detector import Detector
from src.core.models import CanaryTripError, Detection, EntityType
from src.core.restorer import PLACEHOLDER, Restorer
from src.core.vault import Vault

DEFAULT_UPSTREAM = "https://api.anthropic.com"
REQUEST_HEADERS = {"authorization", "x-api-key", "anthropic-version", "anthropic-beta", "content-type"}
RESPONSE_HEADERS = {"content-type", "request-id", "retry-after", "x-should-retry"}
TIMEOUT = httpx.Timeout(600, connect=10)  # long answers can pause for minutes

# Types worth masking again wherever they reappear; names and usernames are too common as words
REPEATABLE = {EntityType.AWS_KEY, EntityType.ANTHROPIC_KEY, EntityType.STRIPE_KEY,
              EntityType.JWT, EntityType.DB_PASSWORD, EntityType.GENERIC_SECRET}
WORDLIKE = re.compile(r"[A-Za-z_./-]+")  # key = "username" must not mask every "username"


TAG_HINT = ("Tags such as <AWS_KEY_1> or <PERSON_1> stand for real values that were hidden for privacy. "
            "Copy a tag exactly when you need its value. You cannot see the value, so do not guess its length, "
            "format or strength, and say so if a question depends on it. Do not call the tag a mistake.")


# --- Request: mask ---

def _text_slots(holder: Any, key: Any) -> Iterator[tuple[Any, Any]]:
    """Yield (container, key) for each maskable text in a content field."""
    value = holder.get(key)
    if isinstance(value, str):
        yield holder, key
    elif isinstance(value, list):
        for block in value:
            if isinstance(block, dict) and block.get("type") == "text":
                yield from _text_slots(block, "text")
            elif isinstance(block, dict) and block.get("type") == "tool_result":
                yield from _text_slots(block, "content")
            elif isinstance(block, dict) and block.get("type") == "tool_use":
                yield from _string_slots(block, "input")


def _string_slots(holder: Any, key: Any) -> Iterator[tuple[Any, Any]]:
    """Yield (container, key) for every string value in nested JSON."""
    value = holder.get(key) if isinstance(holder, dict) else holder[key]
    if isinstance(value, str):
        yield holder, key
    elif isinstance(value, (dict, list)):
        for child in value if isinstance(value, dict) else range(len(value)):
            yield from _string_slots(value, child)


def _sanitize(body: dict, detector: Detector, vault: Vault) -> None:
    """Mask the body in place. Raises CanaryTripError before anything is changed."""
    for text in iter_strings(body):
        detector.detect(text, [])  # no nodes: only the canary check runs

    # Secrets are remembered going forward only. Changing how an earlier message was masked would
    # edit history, which breaks prompt caching and the API's check on thinking blocks.
    known: dict[str, Detection] = {}
    messages = [m for m in body.get("messages") or [] if isinstance(m, dict)]
    for holder, key in [(body, "system"), *((m, "content") for m in messages)]:
        scanned = [(slot, name, scan_text(slot[name], detector))
                   for slot, name in _text_slots(holder, key)]
        for _, _, found in scanned:
            known.update((d.value, d) for d in found
                         if d.entity_type in REPEATABLE and not WORDLIKE.fullmatch(d.value))
        for slot, name, found in scanned:
            slot[name] = vault.redact(slot[name], _add_repeats(slot[name], found, known)).sanitized_text


def _add_tag_hint(body: dict) -> None:
    """Append the note to `system`. Existing blocks stay as they are, so cached prefixes still match."""
    system = body.get("system")
    if not system:
        body["system"] = TAG_HINT
    elif isinstance(system, str):
        body["system"] = f"{system}\n\n{TAG_HINT}"
    elif isinstance(system, list):
        system.append({"type": "text", "text": TAG_HINT})


def _add_repeats(text: str, found: list[Detection], known: dict[str, Detection]) -> list[Detection]:
    """Also mask known secrets in prose, such as a password Claude quoted in an earlier answer."""
    if not known:
        return found
    values = "|".join(re.escape(v) for v in sorted(known, key=len, reverse=True))
    for match in re.finditer(rf"(?<!\w)(?:{values})(?!\w)", text):
        start, end = match.span()
        if any(d.start_char <= start and end <= d.end_char for d in found):
            continue
        found = [d for d in found if d.end_char <= start or end <= d.start_char]
        found.append(replace(known[match.group()], start_char=start, end_char=end, reason="repeated secret"))
    return found


# --- Response: restore ---

def _restore_input(block: dict, key: str, vault: Vault) -> None:
    restorer = Restorer(vault)
    for holder, name in list(_string_slots(block, key)):
        holder[name] = restorer.restore(holder[name]).restored_text


def _restore_message(raw: bytes, vault: Vault, restore_tool_inputs: bool) -> bytes:
    try:
        message = json.loads(raw)
        blocks = message["content"]
    except (ValueError, KeyError, TypeError):
        return raw
    restorer = Restorer(vault)
    for block in blocks if isinstance(blocks, list) else []:
        if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
            block["text"] = restorer.restore(block["text"]).restored_text
        elif restore_tool_inputs and isinstance(block, dict) and block.get("type") == "tool_use":
            _restore_input(block, "input", vault)
    return _compact(message)


async def _sse_events(chunks: AsyncIterator[bytes]) -> AsyncIterator[list[bytes]]:
    """Group a byte stream into events, each a list of lines. Accepts LF and CRLF."""
    pending, lines = b"", []
    async for chunk in chunks:
        *complete, pending = (pending + chunk).split(b"\n")
        for line in complete:
            line = line.removesuffix(b"\r")
            if line:
                lines.append(line)
            elif lines:
                yield lines
                lines = []
    if pending.strip():
        lines.append(pending.removesuffix(b"\r"))
    if lines:
        yield lines


async def _restore_stream(chunks: AsyncIterator[bytes], vault: Vault,
                          restore_tool_inputs: bool) -> AsyncIterator[bytes]:
    restorers: dict[Any, Restorer] = {}  # one per content block, so tails never mix
    tool_inputs: dict[Any, list[str]] = {}  # JSON fragments of each open tool call

    def flush(indexes: Iterable) -> bytes:
        tails = [(i, restorers.pop(i).flush().restored_text) for i in indexes if i in restorers]
        inputs = [(i, "".join(tool_inputs.pop(i))) for i in indexes if i in tool_inputs]
        return b"".join([*(_delta_event(i, "text_delta", "text", tail) for i, tail in tails if tail),
                         *(_delta_event(i, "input_json_delta", "partial_json", _restore_json(raw, vault))
                           for i, raw in inputs if raw)])

    def flush_all() -> bytes:
        return flush([*restorers, *tool_inputs])

    try:
        async for lines in _sse_events(chunks):
            original = b"\n".join(lines) + b"\n\n"
            data = _event_data(lines)
            kind, index = data.get("type"), data.get("index")
            delta = data.get("delta")
            if kind == "content_block_delta" and isinstance(delta, dict) and delta.get("type") == "text_delta":
                text = restorers.setdefault(index, Restorer(vault)).feed(delta.get("text") or "")
                if text:  # empty means the whole chunk may still be a placeholder
                    delta["text"] = text
                    yield _event("content_block_delta", data)
                continue
            if (kind == "content_block_delta" and isinstance(delta, dict) and index in tool_inputs
                    and delta.get("type") == "input_json_delta"):
                tool_inputs[index].append(delta.get("partial_json") or "")
                continue
            if kind == "content_block_start" and restore_tool_inputs:
                block = data.get("content_block")
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    tool_inputs[index] = []
            if kind == "content_block_stop":
                yield flush([index])
            elif kind in ("message_stop", "error"):
                yield flush_all()
            yield original
        yield flush_all()
    except httpx.HTTPError:
        yield flush_all()
        yield _event("error", _error_body("api_error", "SafePrompt lost the connection to the upstream API"))


def _restore_json(raw: str, vault: Vault) -> str:
    """Restore after decoding, so quotes and backslashes in a secret are escaped correctly."""
    try:
        holder = {"input": json.loads(raw)}
        _restore_input(holder, "input", vault)
        return _compact(holder["input"]).decode()
    except (ValueError, RecursionError):  # cut off mid-way
        return raw


def _event_data(lines: list[bytes]) -> dict:
    """Decode the data lines, or return {} for comments and anything that is not a JSON object."""
    try:
        data = json.loads(b"\n".join(line[5:] for line in lines if line.startswith(b"data:")))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _event(name: str, data: dict) -> bytes:
    return b"event: " + name.encode() + b"\ndata: " + _compact(data) + b"\n\n"


def _delta_event(index: Any, kind: str, field: str, value: str) -> bytes:
    return _event("content_block_delta", {"type": "content_block_delta", "index": index,
                                          "delta": {"type": kind, field: value}})


def _compact(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


class _RestoredStream(StreamingResponse):
    """Clears the vault however the stream ends, even if the client leaves before it starts."""

    def __init__(self, upstream: httpx.Response, vault: Vault, headers: dict, restore_tool_inputs: bool) -> None:
        super().__init__(_restore_stream(upstream.aiter_bytes(), vault, restore_tool_inputs), headers=headers)
        self._upstream, self._vault = upstream, vault

    async def __call__(self, scope, receive, send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._vault.clear()
            await self._upstream.aclose()


# --- Mock upstream ---

def _mock_upstream(request: httpx.Request) -> httpx.Response:
    """Answer like the Messages API, repeating the placeholders it was sent."""
    body = json.loads(request.content)
    tags = dict.fromkeys(tag for text in iter_strings(body)
                         for tag in PLACEHOLDER.findall(text.replace(TAG_HINT, "")))
    # The name without brackets stays masked, so the reader sees both sides
    text = "SafePrompt mock. The model saw: " + (", ".join(f"{t[1:-1]} = {t}" for t in tags) or "no placeholders")
    usage = {"input_tokens": 1, "output_tokens": 1}
    message = {"id": "msg_mock", "type": "message", "role": "assistant", "model": body.get("model", "mock"),
               "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
               "stop_sequence": None, "usage": usage}
    if not body.get("stream"):
        return httpx.Response(200, json=message)

    events = [
        {"type": "message_start", "message": {**message, "content": [], "stop_reason": None}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        # Cutting after each "_" splits every placeholder: "<AWS_", "KEY_", "1>"
        *({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": part}}
          for part in re.split(r"(?<=_)", text)),
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
         "usage": {"output_tokens": 1}},
        {"type": "message_stop"},
    ]
    return httpx.Response(200, headers={"content-type": "text/event-stream"},
                          content=b"".join(_event(e["type"], e) for e in events))


# --- App ---

def _error_body(kind: str, message: str) -> dict:
    return {"type": "error", "error": {"type": kind, "message": message}}


def _error(status: int, kind: str, message: str) -> JSONResponse:
    return JSONResponse(_error_body(kind, message), status)


def create_app(mock_mode: bool = False, upstream_transport: Optional[httpx.AsyncBaseTransport] = None,
               canaries: Optional[Iterable[str]] = None, upstream_url: Optional[str] = None,
               restore_tool_inputs: bool = True, inject_tag_hint: bool = True) -> FastAPI:
    """Build the proxy. Mock mode never uses the network or upstream_transport.

    The tag hint goes into every request, even without secrets: adding it halfway through a
    conversation would change the history, which breaks caching and the check on thinking blocks.
    """
    base = (upstream_url or os.environ.get("SAFEPROMPT_UPSTREAM_URL") or DEFAULT_UPSTREAM).rstrip("/")
    detector = Detector(canaries=load_canaries() if canaries is None else canaries)
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(_mock_upstream) if mock_mode else upstream_transport, timeout=TIMEOUT)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        await client.aclose()

    app = FastAPI(title="SafePrompt AI", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "mock_mode": mock_mode}

    @app.post("/v1/messages")
    async def messages(request: Request) -> Response:
        vault, streaming = Vault(), False
        try:
            try:
                body = json.loads(await request.body())
            except (ValueError, RecursionError):
                body = None
            if not isinstance(body, dict):
                return _error(400, "invalid_request_error", "Request body must be a JSON object")

            try:
                await run_in_threadpool(_sanitize, body, detector, vault)
            except CanaryTripError:
                return _error(403, "permission_error", "Blocked by SafePrompt: canary token detected")
            except Exception as exc:  # fail closed; the exception text could quote the prompt
                print(f"SafePrompt: scan failed ({type(exc).__name__})", file=sys.stderr)
                return _error(500, "api_error", f"SafePrompt could not scan the request ({type(exc).__name__}); "
                                                "nothing was sent")

            if inject_tag_hint:
                _add_tag_hint(body)
            headers = [(k, v) for k, v in request.headers.items() if k in REQUEST_HEADERS]
            headers.append(("accept-encoding", "identity"))  # otherwise httpx asks for gzip
            url = f"{base}/v1/messages" + (f"?{request.url.query}" if request.url.query else "")
            try:
                upstream = await client.send(
                    client.build_request("POST", url, headers=headers, content=_compact(body)), stream=True)
                kept = {k: v for k, v in upstream.headers.items()
                        if k in RESPONSE_HEADERS or k.startswith("anthropic-")}
                is_sse = upstream.headers.get("content-type", "").startswith("text/event-stream")
                if upstream.status_code == 200 and is_sse:
                    streaming = True  # the response object now owns the vault
                    return _RestoredStream(upstream, vault,
                                           {**kept, "cache-control": "no-cache", "x-accel-buffering": "no"},
                                           restore_tool_inputs)
                try:
                    raw = await upstream.aread()
                finally:
                    await upstream.aclose()
            except httpx.HTTPError as exc:
                return _error(502, "api_error", f"SafePrompt could not reach the upstream API ({type(exc).__name__})")
            if upstream.status_code == 200:
                raw = _restore_message(raw, vault, restore_tool_inputs)
            return Response(raw, upstream.status_code, kept)
        finally:
            if not streaming:
                vault.clear()

    return app


def main() -> None:
    import uvicorn

    cli = argparse.ArgumentParser(description="SafePrompt AI proxy for the Anthropic Messages API")
    cli.add_argument("--host", default="127.0.0.1")
    cli.add_argument("--port", type=int, default=8000)
    cli.add_argument("--mock", action="store_true", help="answer locally instead of calling Anthropic")
    cli.add_argument("--upstream-url", help=f"default: SAFEPROMPT_UPSTREAM_URL or {DEFAULT_UPSTREAM}")
    cli.add_argument("--no-restore-tool-inputs", action="store_true",
                     help="leave placeholders in tool calls, so commands never receive real secrets")
    cli.add_argument("--no-tag-hint", action="store_true",
                     help="do not add the note that explains the tags to Claude")
    args = cli.parse_args()
    app = create_app(mock_mode=args.mock, upstream_url=args.upstream_url,
                     restore_tool_inputs=not args.no_restore_tool_inputs,
                     inject_tag_hint=not args.no_tag_hint)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
