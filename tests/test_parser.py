import pytest

from src.core.models import TargetNode
from src.core.parser import parse

PYTHON = '''# Ask Priya about billing
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
config = {"api_key": "abc123"}
config["db_pass"] = 'hunter2'
fee = max(amount * 0.02, 10)

class Client:
    """Talks to billing."""
    def __init__(self):
        self.token = "tok_1"
        print("ready")
'''

JAVASCRIPT = '''// call Priya
const upiSecret = "upi_1";
let dbPass = 'hunter2';
/* old
   key */
const config = { apiKey: "abc123", "auth-token": `tok_1` };
this.token = "tok_2";
const fee = Math.max(amount * 0.02, 10);
console.log("ready");
'''

TYPESCRIPT = '''// typed
const key: string = "abc123";
let retries: number = 3;
/* block */
class Client {
  private token: string = "tok_1";
}
'''


def summary(nodes):
    return [(n.node_type, n.text, n.parent_var) for n in nodes]


def assert_offsets(text, nodes):
    for node in nodes:
        assert text[node.start_char:node.end_char] == node.text
    for left, right in zip(nodes, nodes[1:]):
        assert left.end_char <= right.start_char  # sorted, no overlaps


def whole(text):
    return [TargetNode("text", 0, len(text), text, None)]


@pytest.mark.parametrize("language", ["python", None])
def test_python(language):
    nodes = parse(PYTHON, language)
    assert summary(nodes) == [
        ("comment", "# Ask Priya about billing", None),
        ("string", '"AKIAIOSFODNN7EXAMPLE"', "AWS_KEY"),
        ("string", '"api_key"', None),
        ("string", '"abc123"', "api_key"),
        ("string", '"db_pass"', None),
        ("string", "'hunter2'", "db_pass"),
        ("string", '"""Talks to billing."""', None),
        ("string", '"tok_1"', "token"),
        ("string", '"ready"', None),
    ]
    assert_offsets(PYTHON, nodes)


@pytest.mark.parametrize("language", ["javascript", "typescript", None])
def test_javascript(language):
    nodes = parse(JAVASCRIPT, language)
    assert summary(nodes) == [
        ("comment", "// call Priya", None),
        ("string", '"upi_1"', "upiSecret"),
        ("string", "'hunter2'", "dbPass"),
        ("comment", "/* old\n   key */", None),
        ("string", '"abc123"', "apiKey"),
        ("string", '"auth-token"', None),
        ("string", "`tok_1`", "auth-token"),
        ("string", '"tok_2"', "token"),
        ("string", '"ready"', None),
    ]
    assert_offsets(JAVASCRIPT, nodes)


@pytest.mark.parametrize("language", ["typescript", None])
def test_typescript(language):
    nodes = parse(TYPESCRIPT, language)
    assert summary(nodes) == [
        ("comment", "// typed", None),
        ("string", '"abc123"', "key"),
        ("comment", "/* block */", None),
        ("string", '"tok_1"', "token"),
    ]
    assert_offsets(TYPESCRIPT, nodes)


@pytest.mark.parametrize("text, language", [
    ('# ₹500 refund for Priya 🔥\nAWS_KEY = "AKIA1"  # José\nname = "Zoë 🔥"\n', "python"),
    ('// ₹500 refund for Priya 🔥\nconst k = "AKIA1"; // José\nconst n = `Zoë 🔥`;\n', "javascript"),
])
def test_multibyte_offsets(text, language):
    nodes = parse(text, language)
    assert len(nodes) == 4
    assert nodes[1].text == '"AKIA1"'
    assert_offsets(text, nodes)


@pytest.mark.parametrize("text, language, var", [
    ('url = f"db://{cfg["host"]}/x"', "python", "url"),
    ('const url = `db://${get("host")}/x`;', "javascript", "url"),
])
def test_nested_strings_give_one_node(text, language, var):
    nodes = parse(text, language)
    assert len(nodes) == 1
    assert nodes[0].parent_var == var
    assert_offsets(text, nodes)


@pytest.mark.parametrize("text, language, expected", [
    ('K = os.getenv("NAME", "abc")', "python", [('"NAME"', None), ('"abc"', "K")]),
    ('K = os.environ.get("NAME", "abc")', "python", [('"NAME"', None), ('"abc"', "K")]),
    ('K = os.environ["NAME"]', "python", [('"NAME"', None)]),
    ('K = os.environ["NAME"] or "abc"', "python", [('"NAME"', None), ('"abc"', "K")]),
    ('os.environ["NAME"] = "abc"', "python", [('"NAME"', None), ('"abc"', "NAME")]),
    ('const k = process.env["NAME"] || "abc";', "javascript", [('"NAME"', None), ('"abc"', "k")]),
    ('const k = process.env["NAME"] ?? "abc";', "typescript", [('"NAME"', None), ('"abc"', "k")]),
    ('K = load("abc")', "python", [('"abc"', "K")]),  # other calls still pass the name on
])
def test_env_lookup_name_has_no_parent_var(text, language, expected):
    assert [(n.text, n.parent_var) for n in parse(text, language)] == expected


def test_string_in_function_body_ignores_outer_variable():
    text = 'const secretHandler = () => { log("hi"); };'
    assert summary(parse(text, "javascript")) == [("string", '"hi"', None)]


@pytest.mark.parametrize("text", [
    "",
    "  \n",
    'Traceback (most recent call last):\n  File "app.py", line 3, in <module>\nKeyError: \'x\'',
    "2026-12-28 10:00:01 ERROR login failed for priya@acme.io",
    "# Contact\npriya@acme.io",
    "# prod\nAWS_KEY=AKIAIOSFODNN7EXAMPLE",
    '# prod\nuser: "priya"\npassword: hunter2',
    'db:\n  user: "priya"\n  password: hunter2',
])
def test_plain_text_fallback(text):
    assert parse(text)[:1] == whole(text)


def test_unknown_language_falls_back():
    text = 'key = "abc"'
    assert parse(text, "cobol")[:1] == whole(text)


def test_broken_code_falls_back():
    text = 'key = "abc"\nif (:\n  pass = "hunter2'
    assert parse(text, "python")[:1] == whole(text)


def test_plain_text_adds_quoted_assignments():
    text = 'é see self.key = "a\\"b", {\'user\': \'c\'} but x == "d" and say "e"'
    nodes = parse(text)
    assert nodes[:1] == whole(text)
    assert summary(nodes[1:]) == [("string", '"a\\"b"', "self.key"), ("string", "'c'", "user")]
    assert_offsets(text, nodes[1:])


@pytest.mark.parametrize("literal, language", [
    ('"a"', "python"), ("'a'", "python"), ('"""a"""', "python"), ('rb"a"', "python"),
    ('"a"', "javascript"), ("'a'", "javascript"), ("`a`", "javascript"),
])
def test_quotes_are_preserved(literal, language):
    assert summary(parse(f"x = {literal}", language)) == [("string", literal, "x")]
