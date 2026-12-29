import pytest

from src.core.detector import Detector, _is_sensitive, _resolve_overlaps
from src.core.models import CanaryTripError, Detection, DetectionLayer, EntityType, TargetNode
from src.core.parser import parse

# Fake values, split so that repository secret scanners ignore this file
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
ANTHROPIC = "sk-ant-" + "api03-abcDEF123456_xyz-789"
STRIPE = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"
JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0In0" + ".abc-DEF_123"
PASSWORD = "x7#9P!qL2$zM8vK1"
SHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"


def detect(text, language=None, **options):
    found = Detector(**options).detect(text, parse(text, language))
    for d in found:
        assert text[d.start_char:d.end_char] == d.value
    return found


def pairs(found):
    return [(d.entity_type.value, d.value) for d in found]


@pytest.mark.parametrize("entity, value", [
    ("AWS_KEY", AWS),
    ("ANTHROPIC_KEY", ANTHROPIC),
    ("STRIPE_KEY", STRIPE),
    ("STRIPE_KEY", STRIPE.replace("test", "live")),
    ("JWT", JWT),
    ("EMAIL", "priya@acme.io"),
    ("EMAIL", "admin@prod.internal"),
    ("EMAIL", "root@db.local"),
    ("EMAIL", "ops@mail.corp"),
])
def test_regex_in_string_and_comment(entity, value):
    assert pairs(detect(f'x = "{value}"', "python")) == [(entity, value)]
    assert (entity, value) in pairs(detect(f"# see {value}\nx = 1", "python"))


def test_escaped_newline_is_not_part_of_the_email():
    assert pairs(detect(r'x = "Hi\npriya@acme.io"', "python")) == [("EMAIL", "priya@acme.io")]


@pytest.mark.parametrize("path", ["/Users/john/app", "/home/john/app", "/mnt/c/Users/john/app"])
def test_username_in_path(path):
    assert pairs(detect(f'x = "{path}"', "python")) == [("USERNAME", "john")]


@pytest.mark.parametrize("path", [
    r"C:\Users\john\app.py",
    r"C:\\Users\\john\\app.py",
    "C:/Users/john/app.py",
])
def test_username_in_windows_path(path):
    for text in (f'x = "{path}"', f"# see {path}\nx = 1"):
        found = detect(text, "python")
        assert pairs(found) == [("USERNAME", "john")]
        assert found[0].start_char == text.index("john")


def test_username_in_lowercase_windows_path_without_trailing_slash():
    assert pairs(detect(r'x = "c:\users\john"', "python")) == [("USERNAME", "john")]


def test_person_span_around_a_path_hides_the_username():
    # spaCy can call a whole path a PERSON; the wider span wins, so the name is still masked
    fake = FakeAnalyzer(FakeHit("PERSON", 2, 15, 0.85))
    found = detect(r"# c:\users\john", "python", analyzer=fake)
    assert pairs(found) == [("PERSON", r"c:\users\john")]


@pytest.mark.parametrize("host", ["github.com", "gitlab.com", "bitbucket.org"])
def test_git_ssh_remote_is_not_an_email(host):
    assert detect(f'x = "git@{host}:acme/app.git"', "python") == []
    assert detect(f"# clone git@{host}:acme/app.git\nx = 1", "python") == []


@pytest.mark.parametrize("email", ["git@github.com.internal", "git@acme.io", "digit@github.com"])
def test_similar_addresses_are_still_emails(email):
    assert pairs(detect(f'x = "{email}"', "python")) == [("EMAIL", email)]


@pytest.mark.parametrize("name, value", [
    ("db_pass", PASSWORD),
    ("DB_PASS", "P@ss9!xQ"),
    ("DB_PASS", "aB3$xY9!kLm"),
    ("DB_PASS", "aB3$xY9!kLmm"),
    ("DB_PASS", "hunter2"),
    ("DB_PASS", "abc123"),  # shortest length
    ("DB_PASS", "test1234!"),  # contains a placeholder word but is not one
    ("DB_PASS", "my_S3cret!"),
    ("password_hash", "$2b$12$abcdefghijklmnopqrstuv"),  # starts with $ but is not a variable
    ("authHeader", "4f9a1c7e2b8d6035"),
    ("aws_secret", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),  # base64 with slashes is not a path
    ("api_token", SHA),  # a SHA is skipped only in a neutral variable
])
def test_sensitive_assignment_catches(name, value):
    found = detect(f'{name} = "{value}"', "python")
    assert pairs(found) == [("GENERIC_SECRET", value)]
    assert found[0].confidence == 0.85
    assert value not in found[0].reason


@pytest.mark.parametrize("name", ["blob", "password_error"])  # metadata names count as neutral
def test_entropy_catches_in_neutral_variable(name):
    found = detect(f'{name} = "aB3$xY9!kLmN0pQ&rS7tU*vW"', "python")
    assert pairs(found) == [("GENERIC_SECRET", "aB3$xY9!kLmN0pQ&rS7tU*vW")]
    assert found[0].confidence == 0.8


@pytest.mark.parametrize("value", [
    "changeme", "ChangeMe", "password", "secret", "example", "placeholder", "testing", "true",
    "default", "undefined", "redacted", "your_api_key", "my_password", "<your-key>",
    "<GENERIC_SECRET_1>", "********", "xxxxxxxx", "$DB_PASS", "${SECRET}", "Wrong password!", "abc12",
])
def test_placeholder_values_are_skipped(value):
    assert detect(f'DB_PASS = "{value}"', "python") == []


@pytest.mark.parametrize("suffix", [
    "error", "msg", "message", "label", "prompt", "path", "file", "dir", "url", "uri", "host", "port",
    "env", "name", "err", "field", "type", "len", "length", "count", "timeout", "ttl", "ERROR",
])
def test_metadata_names_are_skipped(suffix):
    assert detect(f'password_{suffix} = "InvalidLogin123!"', "python") == []


@pytest.mark.parametrize("code", [
    'label = "aB3$xY9!kLm"',
    'service_id = "service12345"',
    'REMOTE = "git@github.com:Acme-Org/SafePrompt-AI2.git"',
    'x = "git@gitlab.com:Acme-Org/Team-9/SafePrompt-AI2.git"',
])
def test_neutral_strings_are_skipped(code):
    assert detect(code, "python") == []


@pytest.mark.parametrize("name", [
    "API_KEY", "apiKey", "APIKey", "apikey", "auth-token", "password2", "dbPASS", "authHeader",
    "Authorization", "user.creds", "key", "group_api_key", "sort_key_secret",
    "PGPASSWORD", "dbpass", "userpwd", "MYSQLPASSWD", "API_KEYS", "refreshTokens", "secrets", "passwords",
])
def test_sensitive_names(name):
    assert _is_sensitive(name)


@pytest.mark.parametrize("name", [
    "", "author", "monkey", "compass", "bypass", "surpass", "trespass", "passphrase_prompt",
    "PGPASSWORD_FILE", "sort_keys", "tokenizer", "sort_key", "primaryKey", "key_index",
    "passwordError", "PASSWORD_ERROR", "apiKeyName", "password_error_2",
])
def test_harmless_names(name):
    assert not _is_sensitive(name)


@pytest.mark.parametrize("code, language", [
    ('API_KEY = os.getenv("STRIPE_KEY")', "python"),
    ('API_KEY = os.environ["STRIPE_KEY"]', "python"),
    ('const k = process.env["STRIPE_KEY"];', "javascript"),
    ('const apiKey: string = process.env["STRIPE_KEY"];', "typescript"),
    ('author = "priyasharma"', "python"),
    ('sort_key = "created_at"', "python"),
    ('const primaryKey = "user_id";', "javascript"),
    ('const passwordError = "InvalidLogin123!";', "javascript"),
])
def test_harmless_lookups_and_names(code, language):
    assert detect(code, language) == []


@pytest.mark.parametrize("code, language", [
    ('API_KEY = os.getenv("STRIPE_KEY", "hunter2")', "python"),
    ('API_KEY = os.environ.get("STRIPE_KEY", "hunter2")', "python"),
    ('const apiKey = process.env["STRIPE_KEY"] || "hunter2";', "javascript"),
])
def test_env_fallback_is_caught(code, language):
    assert pairs(detect(code, language)) == [("GENERIC_SECRET", "hunter2")]


@pytest.mark.parametrize("code", [
    'PGPASSWORD = "hunter2"', 'dbpass = "hunter2"', 'API_KEYS = ["hunter2"]',
])
def test_joined_and_plural_names_are_caught(code):
    assert pairs(detect(code, "python")) == [("GENERIC_SECRET", "hunter2")]


@pytest.mark.parametrize("code, token", [
    ('x = "Authorization: Bearer abc123real"', "abc123real"),
    ('x = "authorization:Basic dXNlcjpwYXNz"', "dXNlcjpwYXNz"),
    ('headers = {"Authorization": "Bearer abc123real"}', "abc123real"),
    ('headers = {"Authorization": "Bearer onlyletters"}', "onlyletters"),  # sensitive name
    ('x = "bearer abc123real"', "abc123real"),
    ('x = "Basic dXNlcjpwYXNz"', "dXNlcjpwYXNz"),  # base64 with letters only
    ('x = "Token 9f86d081884c"', "9f86d081884c"),
])
def test_auth_header_masks_only_the_token(code, token):
    assert pairs(detect(code, "python")) == [("GENERIC_SECRET", token)]


@pytest.mark.parametrize("code", [
    'x = "Basic authentication"',
    'x = "Basic Authentication"',
    'x = "Token expired"',
    'x = "Token expired!"',
    'x = "Token has expired2"',
    'x = "Authorization: Basic authentication"',
    'x = "Authorization: Bearer <token>"',
    'headers = {"Authorization": "Bearer <token>"}',
    'headers = {"Authorization": "Bearer $API_TOKEN"}',
    'headers = {"Authorization": "Bearer your_api_token"}',
    'headers = {"Authorization": f"Bearer {token}"}',
    'headers = {"Authorization": "Bearer abc12"}',
])
def test_auth_words_and_placeholders_are_skipped(code):
    assert detect(code, "python") == []


@pytest.mark.parametrize("code", [
    'x = max(amount * 0.02, 10)\ny = "ok"',
    'x = "service.py"',
    'x = "550e8400-e29b-41d4-a716-446655440000"',
    'api_key = "550e8400-e29b-41d4-a716-446655440000"',
    f'commit = "{SHA}"',
    'x = "https://api.example.com/v1/customers/billing?id=A1b2C3"',
    'auth_url = "https://api.example.com/v1/customers/billing?id=A1b2C3"',
    'key_file = "./config/Prod-2024/server.pem"',
    'key_file = "/etc/ssl/Prod-2024/server.pem"',
    'key_file = "config/Prod-2024/server.pem"',
    'password_hint = "Your 1st pet, plus a $ sign"',
    'token_name = "service12345"',
    'x = f"postgres://{user}:{password}@{host}/app"',
])
def test_harmless_python(code):
    assert detect(code, "python") == []


@pytest.mark.parametrize("text", [
    "// TODO: call Math.max(a, b)\nconst x = Math.max(a, b);",
    "// FIXME NOTE HACK XXX BUG WARN\nconst x = 1;",
    "// see service.py\nconst x = 1;",
    f"// fixed in {SHA}\nconst x = 1;",
    "// id 550e8400-e29b-41d4-a716-446655440000\nconst x = 1;",
    "// see https://api.example.com/v1/customers\nconst x = 1;",
])
def test_harmless_comments(text):
    assert detect(text, "javascript") == []


@pytest.mark.parametrize("comment", [
    "# Contact {} at {}",
    "# TODO: contact {} at {}",
])
def test_person_and_phone_in_python_comment(comment):
    text = comment.format("Priya Sharma", "415-555-0132") + "\nx = 1"
    assert pairs(detect(text, "python")) == [("PERSON", "Priya Sharma"), ("PHONE", "415-555-0132")]


def test_person_and_phone_in_block_comment_with_unicode():
    text = "/* ₹500 🔥\n * Owner: Rahul Verma\n * call +91 98765 43210\n */\nconst x = 1;"
    assert pairs(detect(text, "javascript")) == [("PERSON", "Rahul Verma"), ("PHONE", "+91 98765 43210")]


class FakeHit:
    def __init__(self, entity_type, start, end, score):
        self.entity_type, self.start, self.end, self.score = entity_type, start, end, score


class FakeAnalyzer:
    def __init__(self, *hits):
        self.hits, self.texts = hits, []

    def analyze(self, text, language, entities):
        self.texts.append(text)
        return self.hits


def test_presidio_sees_only_clean_comments():
    fake = FakeAnalyzer()
    detect('# TODO: hi\nname = "Priya Sharma"\nx = max(1, 2)', "python", analyzer=fake)
    assert fake.texts == ["        hi"]


def test_presidio_score_thresholds():
    fake = FakeAnalyzer(FakeHit("PERSON", 2, 3, 0.59), FakeHit("PERSON", 4, 5, 0.6),
                        FakeHit("PHONE_NUMBER", 6, 7, 0.39), FakeHit("PHONE_NUMBER", 8, 9, 0.4))
    assert pairs(detect("# a b c d", "python", analyzer=fake)) == [("PERSON", "b"), ("PHONE", "d")]


def test_missing_model_is_not_downloaded():
    with pytest.raises(RuntimeError, match="not installed"):
        detect("# hello", "python", spacy_model="en_missing_model")


@pytest.mark.parametrize("text, language", [
    ("INFO Authorization: Bearer abc123real9", None),
    ("INFO authorization:Token abc123real9, status=401", None),
    ("# Authorization: Basic abc123real9", "python"),
    ('x = "Authorization: Bearer abc123real9"', "python"),
    ('x = "Send Authorization: Bearer abc123real9\\n"', "python"),  # the escape is not part of the token
    ("const x = `curl -H 'Authorization: Bearer abc123real9' api`;", "javascript"),
])
def test_authorization_header_token_is_caught_once(text, language):
    assert pairs(detect(text, language)) == [("GENERIC_SECRET", "abc123real9")]


@pytest.mark.parametrize("text, language", [
    ("Authorization: Bearer {token}", None),
    ("Authorization: Bearer <TOKEN>", None),
    ("Authorization: Bearer changeme", None),
    ("INFO: Basic authentication enabled", None),
    ("INFO: Token expired", None),
    ("# Authorization: Bearer authentication is required", "python"),
    ("const x = `Authorization: Bearer ${getToken()}`;", "javascript"),
])
def test_authorization_placeholders_and_prose_are_skipped(text, language):
    assert detect(text, language) == []


def test_authorization_env_reference_is_not_a_secret():
    # spaCy may still tag the word TOKEN as a PERSON, so check only the auth rule
    found = detect("Authorization: Bearer $TOKEN")
    assert all(d.entity_type is not EntityType.GENERIC_SECRET for d in found)


def test_jwt_in_authorization_header_stays_a_jwt():
    assert pairs(detect(f"INFO Authorization: Bearer {JWT}")) == [("JWT", JWT)]


@pytest.mark.parametrize("text", [
    'Fix this: DB_PASS = "hunter2!x"',
    'Fix this:\nDB_PASS = "hunter2!x"\nThanks',
    "é Why does self.db_password='hunter2!x' fail?",
    'export DB_PASS="hunter2!x"',
    'INFO config {"password": "hunter2!x", "port": 1}',
    'INFO {"Authorization": "Bearer hunter2!x"}',
])
def test_quoted_assignment_in_plain_text(text):
    # spaCy may also tag a word such as Bearer as a PERSON, so check only the secret
    found = [p for p in pairs(detect(text)) if p[0] == "GENERIC_SECRET"]
    assert found == [("GENERIC_SECRET", "hunter2!x")]


@pytest.mark.parametrize("text", [
    'Fix this: title = "holiday-photos"',
    'Fix this: DB_PASS = "changeme"',
    'Fix this: password = "Enter your password"',
    'Why is password == "hunter2!x" false?',  # a comparison is not an assignment, as in code
    "It fails with KeyError: 'user_id'",
    'Fix this: DB_PASS = os.environ["DB_PASS"]',
])
def test_harmless_quoted_text_in_plain_text(text):
    assert "GENERIC_SECRET" not in [entity for entity, _ in pairs(detect(text))]


@pytest.mark.parametrize("template", [
    "ERROR cannot connect to {}", '# see {}\nx = 1', 'DATABASE_URL = "{}"', 'DB_SECRET = "{}"', 'Fix this: url = "{}"',
])
@pytest.mark.parametrize("before, password, after", [
    ("postgres://orders_app:", "Winter#2026x", "@db.shop.internal:5432/orders"),  # 2026x@db... looks like an email
    ("postgresql://app:", "p%40ss%23w0rd", "@db.shop.internal/orders"),
    ("postgresql+psycopg2://app:", "a!b#c.d+e", "@db.example.com/orders?sslmode=require"),
    ("mysql://root:", "x", "@localhost:3306/shop"),
    ("mongodb://app:", "John!Smith", "@h1.corp:27017,h2.corp:27017/app"),
    ("mongodb+srv://admin:", "p@ss/w0rd", "@cluster0.example.net/app"),
    ("redis://:", "hunter2", "@localhost:6379"),
    ("rediss://default:", AWS, "@cache.internal:6380/0"),
    ("amqp://guest:", "Zq8$k!7Lm#x2", "@mq.internal:5672/%2f"),
])
def test_only_the_password_of_a_database_uri_is_masked(template, before, password, after):
    text = template.format(before + password + after)
    # spaCy may tag words outside the URI, so check only what is inside it
    start = text.index(before)
    inside = [d for d in detect(text) if d.end_char > start and d.start_char < start + len(before + password + after)]
    assert [(d.entity_type.value, d.value, d.start_char) for d in inside] == [("DB_PASSWORD", password, start + len(before))]


@pytest.mark.parametrize("uri", ["postgres://app@db.example/x", "postgres://db.example:5432/x",
                                 "postgres://app:<DB_PASSWORD_1>@db.example/x", "postgres://app:${PW}@db.example/x"])
def test_database_uri_without_a_real_password(uri):
    assert "DB_PASSWORD" not in [entity for entity, _ in pairs(detect(f"see {uri}"))]


def test_secret_next_to_a_database_uri_is_still_masked():
    text = f'API_KEY = "topsecret|postgres://app:hunter2@db.example/x"'
    assert pairs(detect(text)) == [("GENERIC_SECRET", "topsecret|postgres://app:hunter2@db.example/x")]


def test_overlap_keeps_higher_layer():
    fake = FakeAnalyzer(FakeHit("PERSON", 2, 7, 0.9))
    found = detect("# priya@acme.io", "python", analyzer=fake)
    assert pairs(found) == [("EMAIL", "priya@acme.io")]
    # The assignment rule also matches, but regex wins
    assert pairs(detect(f'api_key = "{STRIPE}"', "python")) == [("STRIPE_KEY", STRIPE)]


def test_password_containing_an_email_is_one_secret():
    value = "Zq8$k@corp.internal!7Lm#x2"
    assert pairs(detect(f'API_SECRET = "{value}"', "python")) == [("GENERIC_SECRET", value)]


def span(layer, start, end, confidence=1.0):
    return Detection(EntityType.GENERIC_SECRET, layer, start, end, "x" * (end - start), confidence, "test")


REGEX, ENTROPY, PRESIDIO = DetectionLayer.REGEX, DetectionLayer.ENTROPY, DetectionLayer.PRESIDIO


@pytest.mark.parametrize("winner, loser", [
    (span(PRESIDIO, 0, 9), span(REGEX, 2, 5)),  # encloses
    (span(ENTROPY, 0, 9), span(REGEX, 0, 5)),  # encloses, same start
    (span(ENTROPY, 0, 9), span(REGEX, 5, 9)),  # encloses, same end
    (span(REGEX, 0, 5), span(ENTROPY, 0, 5)),  # identical: higher layer
    (span(REGEX, 3, 6), span(ENTROPY, 0, 5)),  # partial: higher layer
    (span(REGEX, 3, 9), span(REGEX, 0, 5)),  # partial, same layer: longer
    (span(REGEX, 0, 5, 0.9), span(REGEX, 0, 5, 0.8)),  # identical, same layer: higher confidence
])
def test_overlap_rules(winner, loser):
    assert _resolve_overlaps([winner, loser], 10) == [winner]
    assert _resolve_overlaps([loser, winner], 10) == [winner]


def test_enclosed_span_survives_when_its_outer_span_loses():
    inner, outer, higher = span(PRESIDIO, 0, 2), span(ENTROPY, 0, 6), span(REGEX, 5, 9)
    assert _resolve_overlaps([inner, outer, higher], 10) == [inner, higher]


def test_detections_are_sorted():
    text = f'a = "{STRIPE}"\nb = "priya@acme.io"\nc = "{AWS}"'
    assert [d.entity_type.value for d in detect(text, "python")] == ["STRIPE_KEY", "EMAIL", "AWS_KEY"]


@pytest.mark.parametrize("text", ['x = "CANARY-123"', "CANARY-123 = 1", "log CANARY-123 end"])
def test_canary_blocks_before_other_layers(text):
    fake = FakeAnalyzer()
    with pytest.raises(CanaryTripError) as error:
        Detector(canaries=["CANARY-123"], analyzer=fake).detect(text, [TargetNode("text", 0, len(text), text)])
    assert "CANARY-123" not in str(error.value) + repr(error.value)
    assert fake.texts == []


def test_blank_canary_is_ignored():
    assert detect('x = "ok"', "python", canaries=["", " "]) == []


def test_repr_hides_secret():
    assert PASSWORD not in repr(detect(f'db_pass = "{PASSWORD}"', "python"))
