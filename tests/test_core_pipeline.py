"""End to end: parser -> detector -> vault -> restorer."""
import ast
import subprocess
import sys

import pytest

from src.core.detector import Detector
from src.core.models import CanaryTripError
from src.core.parser import parse
from src.core.restorer import Restorer
from src.core.vault import Vault

# Fake values, split so that repository secret scanners ignore this file
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
PASSWORD = "x7#9P!qL2$zM8vK1"

PYTHON = f'''# ₹500 refund 🔥: contact Priya Sharma at 415-555-0132
AWS_KEY = "{AWS}"
db_pass = '{PASSWORD}'
backup_pass = "{PASSWORD}"
db = "postgres://admin:hunter2@db.example.com/app"
admin = "admin@prod.internal"
commit = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
fee = max(amount * 0.02, 10)  # TODO: move to service.py
'''

MASKED = '''# ₹500 refund 🔥: contact <PERSON_1> at <PHONE_1>
AWS_KEY = "<AWS_KEY_1>"
db_pass = '<GENERIC_SECRET_1>'
backup_pass = "<GENERIC_SECRET_1>"
db = "postgres://admin:<DB_PASSWORD_1>@db.example.com/app"
admin = "<EMAIL_1>"
commit = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
fee = max(amount * 0.02, 10)  # TODO: move to service.py
'''


def redact(text, vault, language=None):
    return vault.redact(text, Detector().detect(text, parse(text, language)))


def test_python_round_trip():
    vault = Vault()
    result = redact(PYTHON, vault)
    assert result.sanitized_text == MASKED
    ast.parse(result.sanitized_text)  # still valid Python
    assert Restorer(vault).restore(result.sanitized_text).restored_text == PYTHON


@pytest.mark.parametrize("size", [1, 7, 50])
def test_streamed_round_trip(size):
    vault = Vault()
    masked = redact(PYTHON, vault).sanitized_text
    restorer = Restorer(vault)
    sent = "".join(restorer.feed(masked[i:i + size]) for i in range(0, len(masked), size))
    result = restorer.flush()
    assert sent + result.restored_text == PYTHON
    assert result.restored_count == 7
    assert result.unmatched_placeholders == []


def test_typescript_round_trip():
    vault = Vault()
    text = f'const apiKey: string = "{AWS}";\nconst top: number = Math.max(a, b);\n'
    result = redact(text, vault)
    assert result.sanitized_text == text.replace(AWS, "<AWS_KEY_1>")
    assert Restorer(vault).restore(result.sanitized_text).restored_text == text


def test_authorization_header_in_a_log():
    text = "INFO Authorization: Bearer abc123real9"
    result = Vault().redact(text, Detector().detect(text, parse(text)))
    assert result.sanitized_text == "INFO Authorization: Bearer <GENERIC_SECRET_1>"


def test_auth_header_and_env_fallback():
    vault = Vault()
    text = 'headers = {"Authorization": "Bearer abc123real"}\nAPI_KEY = os.getenv("STRIPE_KEY", "hunter2")\n'
    result = redact(text, vault)
    assert result.sanitized_text == (
        'headers = {"Authorization": "Bearer <GENERIC_SECRET_1>"}\n'
        'API_KEY = os.getenv("STRIPE_KEY", "<GENERIC_SECRET_2>")\n')
    assert Restorer(vault).restore(result.sanitized_text).restored_text == text


def test_plain_text_log():
    vault = Vault()
    text = 'Traceback (most recent call last):\n  File "/home/alex/service.py", line 4\nfailed for admin@prod.internal'
    masked = redact(text, vault).sanitized_text
    assert masked == text.replace("alex", "<USERNAME_1>").replace("admin@prod.internal", "<EMAIL_1>")


def test_canary_stops_the_pipeline():
    text = 'x = "CANARY-123"'
    with pytest.raises(CanaryTripError):
        Detector(canaries=["CANARY-123"]).detect(text, parse(text))


def test_core_does_not_import_adapter_libraries():
    code = ("import sys, src.core.restorer, src.core.detector, src.core.parser; "
            "print({'fastapi', 'anthropic', 'httpx'} & set(sys.modules))")
    output = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert output.stdout.strip() == "set()"
