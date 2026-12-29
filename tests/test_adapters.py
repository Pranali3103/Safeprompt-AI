import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from src.adapters import anthropic_proxy, cli, scanning
from src.adapters.anthropic_proxy import TAG_HINT, create_app
from src.core.models import Detection, DetectionLayer, EntityType
from src.core.vault import Vault

ROOT = Path(__file__).parent.parent
AWS = "AKIA" + "IOSFODNN7EXAMPLE"  # fake, split so that secret scanners ignore this file
PASSWORD = "hunter2!x"
CANARY = "CANARY-7f3a-tripwire"
ERROR_403 = {"type": "error", "error": {"type": "permission_error",
                                        "message": "Blocked by SafePrompt: canary token detected"}}


# --- Proxy ---

@pytest.fixture
def vaults(monkeypatch):
    """Record every vault the proxy creates."""
    created = []

    class RecordingVault(Vault):
        def __init__(self):
            super().__init__()
            self.used = False
            created.append(self)

        def redact(self, *args, **kwargs):
            result = super().redact(*args, **kwargs)
            self.used = self.used or bool(self._originals)
            return result

    monkeypatch.setattr(anthropic_proxy, "Vault", RecordingVault)
    return created


def assert_cleared(vaults):
    assert len(vaults) == 1 and vaults[0].used
    assert not vaults[0]._originals and not vaults[0]._placeholders


class Upstream:
    """Fake Anthropic API that records requests."""

    def __init__(self, reply=None):
        self.requests = []
        self._reply = reply or (lambda: httpx.Response(200, json=message("ok")))

    def __call__(self, request):
        self.requests.append(request)
        return self._reply()

    @property
    def body(self):
        return json.loads(self.requests[-1].content)


class Chunks(httpx.AsyncByteStream):
    """Send bytes in small pieces, then optionally fail."""

    def __init__(self, data, size, error=None):
        self._data, self._size, self._error = data, size, error

    async def __aiter__(self):
        for i in range(0, len(self._data), self._size):
            yield self._data[i:i + self._size]
        if self._error:
            raise self._error


def message(text):
    return {"id": "msg_1", "type": "message", "role": "assistant", "content": [{"type": "text", "text": text}]}


def request_body(content, **extra):
    return {"model": "claude-opus-5-6", "max_tokens": 100, "messages": [{"role": "user", "content": content}], **extra}


def post(body, upstream=None, path="/v1/messages", headers=None, **options):
    async def run():
        app = create_app(upstream_transport=httpx.MockTransport(upstream or Upstream()), **options)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://proxy") as client:
            content = body if isinstance(body, bytes) else json.dumps(body).encode()
            return await client.post(path, content=content, headers=headers or {})
    return asyncio.run(run())


def sse(*events, newline="\n"):
    return "".join(f"event: {e['type']}{newline}data: {json.dumps(e)}{newline}{newline}" for e in events).encode()


def delta(index, text):
    return {"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": text}}


def stream_reply(data, size=7, error=None):
    return lambda: httpx.Response(200, headers={"content-type": "text/event-stream; charset=utf-8"},
                                  stream=Chunks(data, size, error))


def events(response):
    return [json.loads(line[6:]) for line in response.text.splitlines() if line.startswith("data: ")]


def streamed_text(response, index=0):
    return "".join(e["delta"]["text"] for e in events(response)
                   if e["type"] == "content_block_delta" and e["index"] == index
                   and e["delta"]["type"] == "text_delta")


@pytest.mark.parametrize("auth", [{"Authorization": "Bearer client-token"}, {"X-Api-Key": "client-key"},
                                  {"Authorization": "Bearer client-token", "X-Api-Key": "client-key"}])
def test_request_is_masked_and_headers_forwarded(auth, vaults):
    upstream = Upstream()
    image = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}
    thinking = {"type": "thinking", "thinking": f"about {AWS}", "signature": "sig=="}
    body = {
        "model": "claude-opus-5-6", "max_tokens": 100, "metadata": {"user_id": "u1"},
        "system": [{"type": "text", "text": f"Key {AWS}", "cache_control": {"type": "ephemeral"}}],
        "messages": [
            {"role": "user", "content": f'DB_PASS = "{PASSWORD}"'},
            {"role": "assistant", "content": [thinking, {"type": "tool_use", "id": "t1", "name": "x", "input": {}}]},
            {"role": "user", "content": [
                image,
                {"type": "text", "text": f'key = "{AWS}"'},
                {"type": "tool_result", "tool_use_id": "t1", "content": f"log {AWS}"},
                {"type": "tool_result", "tool_use_id": "t2", "content": [{"type": "text", "text": f"log {AWS}"}, image]},
            ]},
        ],
    }
    response = post(body, upstream, "/v1/messages?beta=true&x=a%20b",
                    {**auth, "anthropic-version": "2026-10-21", "anthropic-beta": "a,b", "cookie": "private",
                     "content-type": "application/json", "accept-encoding": "gzip"})
    assert response.status_code == 200

    expected = json.loads(json.dumps(body))
    expected["system"][0]["text"] = "Key <AWS_KEY_1>"
    expected["messages"][0]["content"] = 'DB_PASS = "<GENERIC_SECRET_1>"'
    blocks = expected["messages"][2]["content"]
    blocks[1]["text"] = 'key = "<AWS_KEY_1>"'
    blocks[2]["content"] = blocks[3]["content"][0]["text"] = "log <AWS_KEY_1>"
    expected["system"].append({"type": "text", "text": TAG_HINT})
    assert upstream.body == expected  # nothing else changed or added

    sent = upstream.requests[0]
    assert str(sent.url) == "https://api.anthropic.com/v1/messages?beta=true&x=a%20b"
    assert sent.headers["host"] == "api.anthropic.com"
    assert int(sent.headers["content-length"]) == len(sent.content)
    assert sent.headers["accept-encoding"] == "identity"
    assert sent.headers["anthropic-version"] == "2026-10-21" and sent.headers["anthropic-beta"] == "a,b"
    assert "cookie" not in sent.headers
    for name in ("Authorization", "X-Api-Key"):
        assert sent.headers.get(name) == auth.get(name)
    assert_cleared(vaults)


def test_string_system_is_masked():
    upstream = Upstream()
    post(request_body("hi", system=f"Key {AWS}"), upstream)
    assert upstream.body["system"] == f"Key <AWS_KEY_1>\n\n{TAG_HINT}"


BLOCK = {"type": "text", "text": "Be brief", "cache_control": {"type": "ephemeral"}}


@pytest.mark.parametrize("system, expected", [
    (None, TAG_HINT), ("", TAG_HINT), ([], TAG_HINT), ("Be brief", f"Be brief\n\n{TAG_HINT}"),
    ([BLOCK] * 4, [BLOCK] * 4 + [{"type": "text", "text": TAG_HINT}]),
])
def test_tag_hint_is_always_the_same_and_comes_last(system, expected):
    upstream = Upstream()
    for content in ("no secrets", f"key {AWS}"):
        post(request_body(content, system=system), upstream)
        assert upstream.body["system"] == expected
    post(request_body("hi"), upstream)
    assert upstream.body["system"] == TAG_HINT


@pytest.mark.parametrize("extra", [{}, {"system": "Be brief"}, {"system": [BLOCK]}])
def test_tag_hint_can_be_turned_off(extra):
    upstream = Upstream()
    post(request_body("hi", **extra), upstream, inject_tag_hint=False)
    assert upstream.body == request_body("hi", **extra)


def test_database_password_is_masked_and_the_rest_stays_readable():
    uri = "postgres://orders_app:Winter#2026x@db.shop.internal:5432/orders"
    upstream = Upstream()
    post(request_body(f"Cannot connect to {uri}. I also typed Winter#2026x by hand."), upstream)
    assert upstream.body["messages"][0]["content"] == (
        "Cannot connect to postgres://orders_app:<DB_PASSWORD_1>@db.shop.internal:5432/orders."
        " I also typed <DB_PASSWORD_1> by hand.")


def test_restored_password_is_masked_again_in_the_next_turn():
    first = request_body(f'DB_PASS = "{PASSWORD}"\nkey = "username"')
    upstream = Upstream()
    post(first, upstream)
    sent_first = upstream.body["messages"]

    second = {**first, "messages": first["messages"] + [
        {"role": "assistant", "content": f"Rotate {PASSWORD} for this username."},
        {"role": "user", "content": f"Is {PASSWORD} weak?"}]}
    post(second, upstream)
    sent = upstream.body["messages"]
    assert sent[:1] == sent_first  # history must not change between turns
    assert [m["content"] for m in sent[1:]] == [
        "Rotate <GENERIC_SECRET_1> for this username.", "Is <GENERIC_SECRET_1> weak?"]


def test_repeated_secret_containing_an_email_is_masked_whole():
    secret = "Zq8$k@corp.internal!7Lm#x2"
    upstream = Upstream()
    post(request_body([{"type": "text", "text": f'DB_PASS = "{secret}"'},
                       {"type": "text", "text": f"I leaked {secret} today"}]), upstream)
    assert upstream.body["messages"][0]["content"][1]["text"] == "I leaked <GENERIC_SECRET_1> today"


@pytest.mark.parametrize("body", [
    request_body(f"please use {CANARY}"),
    request_body("hi", system=[{"type": "text", "text": CANARY}]),
    request_body([{"type": "tool_result", "tool_use_id": "t", "content": [{"type": "text", "text": CANARY}]}]),
    request_body([{"type": "tool_use", "id": "t", "name": "x", "input": {"a": [{CANARY: 1}]}}]),
])
def test_canary_blocks_before_upstream(body, monkeypatch, capfd):
    monkeypatch.setenv("SAFEPROMPT_CANARIES", f"other, {CANARY}")
    upstream = Upstream()
    response = post(body, upstream)
    assert response.status_code == 403 and response.json() == ERROR_403
    assert CANARY not in response.text and upstream.requests == []
    assert CANARY not in "".join(capfd.readouterr())


@pytest.mark.parametrize("restore", [True, False])
def test_json_response_is_restored(restore, vaults):
    tool_use = {"type": "tool_use", "id": "t", "name": "x", "input": {"k": ["<AWS_KEY_1>", 1, None], "n": {"a": "<A"}}}
    reply = message("Use <AWS_KEY_1>, not <AWS_KEY_9>")
    reply["content"].append(tool_use)
    upstream = Upstream(lambda: httpx.Response(200, json=reply, headers={"request-id": "req_1"}))
    response = post(request_body(AWS), upstream, restore_tool_inputs=restore)
    if restore:
        tool_use["input"]["k"][0] = AWS
    assert response.json()["content"] == [{"type": "text", "text": f"Use {AWS}, not <AWS_KEY_9>"}, tool_use]
    assert response.headers["request-id"] == "req_1"
    assert_cleared(vaults)


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("size", [1, 7, 100_000])
def test_stream_is_restored(newline, size, vaults):
    signature = {"type": "content_block_delta", "index": 0,
                 "delta": {"type": "signature_delta", "signature": "<AWS_KEY_1>=="}}
    tool_input = {"type": "content_block_delta", "index": 2,
                  "delta": {"type": "input_json_delta", "partial_json": '{"a": "<'}}
    start = [{"type": "message_start", "message": {"id": "m", "content": []}},
             {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}]
    end = [{"type": "content_block_stop", "index": 0},
           {"type": "content_block_stop", "index": 1},
           {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5}},
           {"type": "message_stop"}]
    data = sse(*start, delta(0, "Key é "), delta(0, "<AWS_"), {"type": "ping"}, delta(1, "<Button> <AWS_KEY"),
               delta(0, "KEY_"), signature, tool_input, delta(0, "1>"), delta(1, "_1> a <"), {"type": "future_event"},
               delta(0, " end <AWS"), *end, newline=newline)
    data = f": keep-alive{newline}{newline}".encode() + data
    response = post(request_body(AWS, stream=True), Upstream(stream_reply(data, size)))

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache" and response.headers["x-accel-buffering"] == "no"
    assert response.text.startswith(": keep-alive\n\nevent: message_start\n")
    assert streamed_text(response, 0) == f"Key é {AWS} end <AWS"
    assert streamed_text(response, 1) == f"<Button> {AWS} a <"

    received = events(response)
    assert all(e["delta"].get("text") != "" for e in received if e["type"] == "content_block_delta")
    for untouched in [*start, {"type": "ping"}, signature, tool_input, {"type": "future_event"}]:
        assert untouched in received
    # Each held-back tail comes just before its own block stops
    assert received[-6:] == [delta(0, "<AWS"), end[0], delta(1, "<"), *end[1:]]
    assert [b.split("\n")[0] for b in response.text.split("\n\n")[1:-1]] == [f"event: {e['type']}" for e in received]
    assert_cleared(vaults)


QUOTED = 'p"ss\\word'  # p"ss\word
WINDOWS_PATH = r"C:\Users\john\app.py"
TOOL_START = {"type": "content_block_start", "index": 1,
              "content_block": {"type": "tool_use", "id": "t", "name": "Write", "input": {}}}


def input_delta(part):
    return {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": part}}


def tool_input_json(response):
    return "".join(e["delta"]["partial_json"] for e in events(response)
                   if e["type"] == "content_block_delta" and e["delta"]["type"] == "input_json_delta")


def tool_request():
    return request_body(f"Open {WINDOWS_PATH}\n```python\nDB_PASS = '{QUOTED}'\n```", stream=True)


@pytest.mark.parametrize("size", [1, 100_000])
def test_streamed_tool_input_is_restored_as_valid_json(size, vaults):
    raw = json.dumps({"file_path": r"C:\Users\<USERNAME_1>\app.py", "content": "P = '<GENERIC_SECRET_1>'\n", "n": 1})
    parts = [input_delta(raw[i:i + 5]) for i in range(0, len(raw), 5)]
    stop = {"type": "content_block_stop", "index": 1}
    data = sse(TOOL_START, input_delta(""), *parts[:3], delta(0, "hi"), {"type": "ping"}, *parts[3:], stop,
               {"type": "message_stop"})
    response = post(tool_request(), Upstream(stream_reply(data, size)))
    assert json.loads(tool_input_json(response)) == {
        "file_path": WINDOWS_PATH, "content": f"P = '{QUOTED}'\n", "n": 1}
    assert [e["type"] for e in events(response)] == [
        "content_block_start", "content_block_delta", "ping", "content_block_delta", "content_block_stop", "message_stop"]
    assert_cleared(vaults)


def test_streamed_tool_input_stays_masked_when_disabled():
    parts = [input_delta('{"a": "<GENERIC_'), input_delta('SECRET_1>"}')]
    data = sse(TOOL_START, *parts, {"type": "content_block_stop", "index": 1})
    response = post(tool_request(), Upstream(stream_reply(data)), restore_tool_inputs=False)
    assert events(response)[1:3] == parts


@pytest.mark.parametrize("raw, end", [
    ('{"a": "<GENERIC_SECRET_1>', [{"type": "message_stop"}]),  # cut off
    ('{"a": "<GENERIC_SECRET_1>', []),
    ("", [{"type": "content_block_stop", "index": 1}]),
])
def test_incomplete_tool_input_is_passed_on(raw, end, vaults):
    response = post(tool_request(), Upstream(stream_reply(sse(TOOL_START, input_delta(raw), *end))))
    assert tool_input_json(response) == raw
    assert_cleared(vaults)


def test_restored_tool_input_is_masked_again_in_history():
    call = {"type": "tool_use", "id": "t", "name": "Write",
            "input": {"file_path": WINDOWS_PATH, "edits": [{"new": f"use {PASSWORD}"}], "n": 1}}
    body = request_body(f'DB_PASS = "{PASSWORD}"')
    body["messages"].append({"role": "assistant", "content": [call]})
    upstream = Upstream()
    post(body, upstream)
    assert upstream.body["messages"][1]["content"][0]["input"] == {
        "file_path": r"C:\Users\<USERNAME_1>\app.py", "edits": [{"new": "use <GENERIC_SECRET_1>"}], "n": 1}


# --- Code fences and line-numbered files ---

@pytest.mark.parametrize("text", [
    'Fix this:\n```python\nDB_PASS = "hunter2!x"\n```\nThanks!',
    '```\nDB_PASS = "hunter2!x"\n```',
    '```js\r\nconst dbPass = "hunter2!x";\r\n```\r\nand\r\n~~~ts\r\nlet dbPass: string = "hunter2!x";\r\n~~~',
    'é 1.\n   ```py title="a"\n   DB_PASS = "hunter2!x"\n   ```',
    'Not closed:\n```python\nDB_PASS = "hunter2!x"\n',
    '1\tDB_PASS = "hunter2!x"',
    '     1→DB_PASS = "hunter2!x"',
    '     9→def f():\n    10→    DB_PASS = "hunter2!x"\n    11→    return 1\n\n<system-reminder>Be careful.</system-reminder>',
    '40\t    DB_PASS = "hunter2!x"\n41\t    return 1\n',  # starts in the middle of a function
    '1\t# Setup\n2\t```python\n3\tDB_PASS = "hunter2!x"\n4\t```',
    '```\n1\tDB_PASS = "hunter2!x"\n2\tx = 1\n```',
    # Splitting at the fence inside the docstring would break the code around it
    '1\tdef f():\n2\t    """Use:\n3\t    ```\n4\t    f()\n5\t    ```\n6\t    """\n7\tDB_PASS = "hunter2!x"',
])
def test_wrapped_code_is_masked_in_place(text):
    upstream = Upstream()
    post(request_body(text), upstream)
    assert upstream.body["messages"][0]["content"] == text.replace(PASSWORD, "<GENERIC_SECRET_1>")


@pytest.mark.parametrize("text", [
    'Fix this: DB_PASS = "hunter2!x"',
    '```bash\nexport DB_PASS="hunter2!x"\n```',
    '```python\ndef f(:\n    DB_PASS = "hunter2!x"\n```',  # does not parse
    '1\tend of docstring"""\n2\tDB_PASS = "hunter2!x"',
])
def test_quoted_assignment_outside_valid_code_is_masked(text):
    upstream = Upstream()
    post(request_body(text), upstream)
    assert upstream.body["messages"][0]["content"] == text.replace(PASSWORD, "<GENERIC_SECRET_1>")


def test_prose_around_code_is_still_masked():
    text = f'Mail a@b.io\n```python\nkey = {AWS}\nDB_PASS = "{PASSWORD}"\n```\nthen c@d.io'
    upstream = Upstream()
    post(request_body(text), upstream)
    assert upstream.body["messages"][0]["content"] == (
        'Mail <EMAIL_1>\n```python\nkey = <AWS_KEY_1>\nDB_PASS = "<GENERIC_SECRET_1>"\n```\nthen <EMAIL_2>')


def test_value_crossing_a_line_number_keeps_the_number():
    text = "1\tJohn\n2\tSmith"
    found = [Detection(EntityType.PERSON, DetectionLayer.PRESIDIO, 0, 10, "John\nSmith", 0.9, "x")]
    mapped = list(scanning._map_back(text, found, [2, 3, 4, 5, 6, 9, 10, 11, 12, 13]))
    assert [(d.start_char, d.end_char, d.value) for d in mapped] == [(2, 6, "John"), (9, 14, "Smith")]


def test_stream_ending_early_keeps_the_tail(vaults):
    response = post(request_body(AWS, stream=True), Upstream(stream_reply(sse(delta(0, "a <AWS_KEY_1> <AWS")))))
    assert streamed_text(response) == f"a {AWS} <AWS"
    assert_cleared(vaults)


def test_connection_lost_mid_stream(vaults):
    reply = stream_reply(sse(delta(0, "a <AWS")), error=httpx.ReadError("boom"))
    response = post(request_body(AWS, stream=True), Upstream(reply))
    assert streamed_text(response) == "a <AWS"
    assert events(response)[-1]["type"] == "error"
    assert_cleared(vaults)


def test_client_disconnect_clears_the_vault(vaults):
    async def run():
        app = create_app(upstream_transport=httpx.MockTransport(Upstream(stream_reply(sse(delta(0, "x"))))))
        body = json.dumps(request_body(AWS, stream=True)).encode()
        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "method": "POST",
                 "path": "/v1/messages", "raw_path": b"/v1/messages", "query_string": b"", "headers": [],
                 "http_version": "1.1", "scheme": "http"}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(_):
            raise OSError("client left")
        await app(scope, receive, send)

    with pytest.raises(Exception):
        asyncio.run(run())
    assert_cleared(vaults)


@pytest.mark.parametrize("stream", [False, True])
def test_mock_mode(stream, vaults):
    upstream = Upstream()
    text = f'key = "{AWS}"\nDB_PASS = "{PASSWORD}"'
    response = post(request_body(text, stream=stream), upstream, mock_mode=True)
    received = streamed_text(response) if stream else response.json()["content"][0]["text"]
    assert received.endswith(f"AWS_KEY_1 = {AWS}, GENERIC_SECRET_1 = {PASSWORD}")
    assert upstream.requests == []
    if stream:
        assert [e["type"] for e in events(response) if e["type"] != "content_block_delta"] == [
            "message_start", "content_block_start", "content_block_stop", "message_delta", "message_stop"]
    assert_cleared(vaults)


@pytest.mark.parametrize("mock_mode", [False, True])
def test_health(mock_mode):
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(create_app(mock_mode=mock_mode)),
                                     base_url="http://proxy") as client:
            return await client.get("/health")
    assert asyncio.run(run()).json() == {"status": "ok", "mock_mode": mock_mode}


@pytest.mark.parametrize("status", [401, 429, 529])
@pytest.mark.parametrize("stream", [False, True])
def test_upstream_errors_pass_through(status, stream, vaults):
    error = {"type": "error", "error": {"type": "some_error", "message": "no"}}
    upstream = Upstream(lambda: httpx.Response(status, json=error, headers={"retry-after": "7"}))
    response = post(request_body(AWS, stream=stream), upstream)
    assert response.status_code == status and response.json() == error
    assert response.headers["retry-after"] == "7"
    assert_cleared(vaults)


def test_unreachable_upstream(vaults):
    def fail():
        raise httpx.ConnectError("no route")
    response = post(request_body(AWS), Upstream(fail))
    assert response.status_code == 502 and response.json()["error"]["type"] == "api_error"
    assert_cleared(vaults)


def test_scan_failure_sends_nothing(monkeypatch, capfd):
    def broken(text, detector):
        raise ValueError(text)
    monkeypatch.setattr(anthropic_proxy, "scan_text", broken)
    upstream = Upstream()
    response = post(request_body(AWS), upstream)
    assert response.status_code == 500 and upstream.requests == []
    assert AWS not in response.text + "".join(capfd.readouterr())


@pytest.mark.parametrize("body", [b"", b"{bad", b"[]", b"\xff"])
def test_invalid_body_is_refused(body):
    upstream = Upstream()
    assert post(body, upstream).status_code == 400
    assert upstream.requests == []


# --- Claude Code hook ---

def run_hook(event):
    data = event if isinstance(event, bytes) else json.dumps(event).encode()
    result = subprocess.run([sys.executable, "-m", "src.adapters.claude_hook"], input=data, cwd=ROOT,
                            capture_output=True, env={**os.environ, "SAFEPROMPT_CANARIES": CANARY}, timeout=60)
    assert result.stdout == b""
    return result.returncode, result.stderr.decode()


def tool(name, **tool_input):
    return {"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": tool_input}


@pytest.mark.parametrize("event", [
    {"hook_event_name": "UserPromptSubmit", "prompt": "Fix the login bug for John Smith"},
    {"hook_event_name": "Stop", "prompt": AWS},
    tool("Read", file_path=r"C:\Users\dev\app.py"),
    tool("Edit", file_path="/home/dev/app.py", old_string="x = 1", new_string="x = 2"),
    {},
])
def test_hook_allows(event):
    assert run_hook(event) == (0, "")


@pytest.mark.parametrize("event, secret, expected", [
    ({"hook_event_name": "UserPromptSubmit", "prompt": f"use {AWS}"}, AWS,
     "UserPromptSubmit prompt: 1 x AWS_KEY (REGEX)"),
    ({"hook_event_name": "UserPromptSubmit", "prompt": f"use {CANARY}"}, CANARY,
     "UserPromptSubmit prompt: 1 x CANARY (CANARY)"),
    ({"hook_event_name": "UserPromptSubmit", "prompt": f'Fix this: DB_PASS = "{PASSWORD}"'}, PASSWORD,
     "UserPromptSubmit prompt: 1 x GENERIC_SECRET (ENTROPY)"),
    ({"hook_event_name": "UserPromptSubmit", "prompt": "see postgres://app:Winter#2026x@db.shop.internal/x"},
     "Winter", "UserPromptSubmit prompt: 1 x DB_PASSWORD (REGEX)"),
    (tool("Bash", command=f"aws configure set aws_access_key_id {AWS}"), AWS,
     "PreToolUse tool_input.command: 1 x AWS_KEY (REGEX)"),
    (tool("Write", file_path=r"C:\Users\dev\app.py", content=f'DB_PASS = "{PASSWORD}"'), PASSWORD,
     "PreToolUse tool_input.content: 1 x GENERIC_SECRET (ENTROPY)"),
    (tool("Write", content=f'Run:\n```python\nDB_PASS = "{PASSWORD}"\n```'), PASSWORD,
     "PreToolUse tool_input.content: 1 x GENERIC_SECRET (ENTROPY)"),
    (tool("Read", file_path=f"/home/dev/{CANARY}.txt"), CANARY, "PreToolUse tool_input.file_path: 1 x CANARY"),
    (tool("mcp__x__y", items=[{"value": AWS}]), AWS, "PreToolUse tool_input.items: 1 x AWS_KEY"),
])
def test_hook_blocks_without_printing_the_secret(event, secret, expected):
    code, stderr = run_hook(event)
    assert code == 2 and expected in stderr and secret not in stderr


@pytest.mark.parametrize("data", [b"", b"[1]", b'{"prompt": "' + AWS.encode()])
def test_hook_fails_closed_on_bad_input(data):
    code, stderr = run_hook(data)
    assert code == 2 and "not a JSON object" in stderr and AWS not in stderr


def test_settings_example():
    path = ROOT / ".claude" / "settings.example.json"
    hooks = json.loads(path.read_text(encoding="utf-8"))["hooks"]
    assert set(hooks) == {"UserPromptSubmit", "PreToolUse"}
    for groups in hooks.values():
        for handler in groups[0]["hooks"]:
            assert handler == {"type": "command", "command": "python -m src.adapters.claude_hook", "timeout": 30}


# --- CLI ---

@pytest.fixture
def code_file(tmp_path):
    def write(text, name="app.py"):
        path = tmp_path / name
        path.write_bytes(text.encode())
        return str(path)
    return write


def test_scan_clean(code_file, capsys):
    path = code_file("x = 1\n")
    assert cli.main(["scan", path]) == 0
    assert "clean" in capsys.readouterr().out


def test_scan_finds_a_password_in_a_sentence(code_file):
    assert cli.main(["scan", code_file(f'Fix this: DB_PASS = "{PASSWORD}"', "notes.txt")]) == 1


def test_scan_finds_secrets(code_file, capsys):
    path = code_file(f'x = 1\nkey = "{AWS}"\n')
    assert cli.main(["scan", path]) == 1
    output = capsys.readouterr().out
    assert "line 2" in output and "AWS_KEY" in output and AWS not in output

    assert cli.main(["scan", path, "--json"]) == 1
    output = capsys.readouterr().out
    assert AWS not in output
    assert json.loads(output)["detections"] == [{"line": 2, "start_char": 13, "end_char": 33,
                                                 "entity_type": "AWS_KEY", "layer": "REGEX", "confidence": 1.0}]


@pytest.mark.parametrize("command", [["scan"], ["scan", "--json"], ["redact"]])
def test_cli_canary(command, code_file, capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("SAFEPROMPT_CANARIES", CANARY)
    path, output = code_file(f'x = "{CANARY}"'), tmp_path / "out.py"
    extra = ["-o", str(output)] if command == ["redact"] else []
    assert cli.main([*command, path, *extra]) == 2
    captured = capsys.readouterr()
    assert CANARY not in captured.out + captured.err and not output.exists()
    # --canaries replaces the environment variable
    assert cli.main([*command, path, *extra, "--canaries", "other"]) == 0


def test_redact(code_file, capfdbinary, tmp_path):
    path = code_file(f'key = "{AWS}"\r\nDB_PASS = "{PASSWORD}"  # é\r\n')
    expected = 'key = "<AWS_KEY_1>"\r\nDB_PASS = "<GENERIC_SECRET_1>"  # é\r\n'.encode()
    assert cli.main(["redact", path]) == 0
    assert capfdbinary.readouterr().out == expected
    assert cli.main(["redact", path, "-o", str(tmp_path / "out.py")]) == 0
    assert (tmp_path / "out.py").read_bytes() == expected


def test_cli_reads_stdin_as_a_module():
    result = subprocess.run([sys.executable, "-m", "src.adapters.cli", "redact", "-"], cwd=ROOT, timeout=60,
                            input=f'key = "{AWS}"'.encode(), capture_output=True)
    assert (result.returncode, result.stdout) == (0, b'key = "<AWS_KEY_1>"')


def test_unreadable_file_is_not_reported_clean(tmp_path, capsys):
    assert cli.main(["scan", str(tmp_path / "missing.py")]) == 3
    assert "FileNotFoundError" in capsys.readouterr().err
