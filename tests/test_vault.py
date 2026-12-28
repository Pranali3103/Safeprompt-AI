import pytest

from src.core.models import Detection, DetectionLayer, EntityType
from src.core.vault import Vault


def find(text, value, entity_type=EntityType.GENERIC_SECRET, after=0):
    start = text.index(value, after)
    return Detection(entity_type, DetectionLayer.REGEX, start, start + len(value), value, 1.0, "test")


def test_redact_keeps_quotes_and_numbers_each_type():
    text = 'a = "one"\nb = \'two\'\nc = "me@x.io"'
    result = Vault().redact(
        text, [find(text, "me@x.io", EntityType.EMAIL), find(text, "one"), find(text, "two")], "python")
    assert result.sanitized_text == 'a = "<GENERIC_SECRET_1>"\nb = \'<GENERIC_SECRET_2>\'\nc = "<EMAIL_1>"'
    assert result.placeholder_map == {
        "<GENERIC_SECRET_1>": "one", "<GENERIC_SECRET_2>": "two", "<EMAIL_1>": "me@x.io"}
    assert [d.value for d in result.detections] == ["one", "two", "me@x.io"]
    assert result.language == "python"
    assert result.latency_ms >= 0


def test_same_value_gets_same_placeholder_across_calls():
    vault = Vault()
    text = "abc abc"
    result = vault.redact(text, [find(text, "abc"), find(text, "abc", after=1)])
    assert result.sanitized_text == "<GENERIC_SECRET_1> <GENERIC_SECRET_1>"
    assert vault.redact("abc", [find("abc", "abc")]).sanitized_text == "<GENERIC_SECRET_1>"


def test_placeholder_already_in_text_is_not_reused():
    vault = Vault()
    text = "<GENERIC_SECRET_1> abc"
    assert vault.redact(text, [find(text, "abc")]).sanitized_text == "<GENERIC_SECRET_1> <GENERIC_SECRET_2>"
    assert vault.get_original("<GENERIC_SECRET_1>") is None


def test_no_detections_leaves_text_unchanged():
    assert Vault().redact("hello", []).sanitized_text == "hello"


def test_clear_forgets_secrets_and_never_reuses_a_number():
    vault = Vault()
    vault.redact("abc", [find("abc", "abc")])
    assert vault.get_original("<GENERIC_SECRET_1>") == "abc"
    vault.clear()
    assert vault.get_original("<GENERIC_SECRET_1>") is None
    assert vault.redact("new", [find("new", "new")]).sanitized_text == "<GENERIC_SECRET_2>"


@pytest.mark.parametrize("text, values", [("abcdef", ["abcd", "cdef"]), ("abcdef", ["abc", "ab"])])
def test_overlap_is_rejected_without_showing_the_secret(text, values):
    with pytest.raises(ValueError) as error:
        Vault().redact(text, [find(text, v) for v in values])
    assert not any(v in str(error.value) for v in values)


def test_span_that_does_not_match_text_is_rejected():
    with pytest.raises(ValueError):
        Vault().redact("xxabc", [find("abc", "abc")])


def test_repr_hides_secret():
    vault = Vault()
    result = vault.redact("hunter2", [find("hunter2", "hunter2")])
    assert "hunter2" not in repr(vault) + repr(result)
