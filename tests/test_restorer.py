import pytest

from src.core.models import Detection, DetectionLayer, EntityType
from src.core.restorer import Restorer
from src.core.vault import Vault

TAG = "<GENERIC_SECRET_1>"


@pytest.fixture
def restorer():
    vault = Vault()
    vault.redact("hunter2", [
        Detection(EntityType.GENERIC_SECRET, DetectionLayer.ENTROPY, 0, 7, "hunter2", 1.0, "test")])
    return Restorer(vault)


def test_restore_full_text(restorer):
    result = restorer.restore(f'a = "{TAG}"; b = "{TAG}"')
    assert result.restored_text == 'a = "hunter2"; b = "hunter2"'
    assert result.restored_count == 2
    assert result.unmatched_placeholders == []


@pytest.mark.parametrize("split", range(1, len(TAG)))
def test_placeholder_split_anywhere(restorer, split):
    assert restorer.feed("x " + TAG[:split]) == "x "
    assert restorer.feed(TAG[split:] + " y") == "hunter2 y"
    result = restorer.flush()
    assert (result.restored_text, result.restored_count) == ("", 1)


def test_one_character_at_a_time(restorer):
    text = f"if a < b: Array<string> <Button> {TAG} <div> <EMAIL_9>"
    sent = "".join(restorer.feed(c) for c in text)
    result = restorer.flush()
    assert sent + result.restored_text == text.replace(TAG, "hunter2")
    assert result.restored_count == 1
    assert result.unmatched_placeholders == ["<EMAIL_9>"]


@pytest.mark.parametrize("held, breaker", [
    ("<", "d"), ("<B", "u"), ("<", " "), ("<", "/"), ("<AWS_", "k"), ("<AWS_KEY_1", "x"),
    ("<AWS", "1"), ("<T", ">"), ("<_", "1"),
])
def test_tail_is_released_as_soon_as_it_breaks(restorer, held, breaker):
    assert restorer.feed(held) == ""
    assert restorer.feed(breaker) == held + breaker


def test_new_bracket_releases_the_old_tail(restorer):
    assert restorer.feed("<AWS_<") == "<AWS_"
    assert restorer.feed(TAG[1:]) == "hunter2"


@pytest.mark.parametrize("text", ["<Button>", "<div>", "Array<string>", "a < b", "<T>", "</div>"])
def test_code_is_not_held(restorer, text):
    assert restorer.feed(text) == text


def test_unknown_placeholder_is_kept_and_recorded_once(restorer):
    result = restorer.restore("<AWS_KEY_7> <AWS_KEY_7>")
    assert result.restored_text == "<AWS_KEY_7> <AWS_KEY_7>"
    assert result.restored_count == 0
    assert result.unmatched_placeholders == ["<AWS_KEY_7>"]


def test_flush_returns_tail_and_resets(restorer):
    assert restorer.feed(f"{TAG} <AWS_") == "hunter2 "
    result = restorer.flush()
    assert (result.restored_text, result.restored_count) == ("<AWS_", 1)
    result = restorer.flush()
    assert (result.restored_text, result.restored_count) == ("", 0)


def test_restore_does_not_disturb_a_stream(restorer):
    restorer.feed(TAG[:5])
    restorer.restore("<EMAIL_9>")
    assert restorer.feed(TAG[5:]) == "hunter2"
    assert restorer.flush().unmatched_placeholders == []


def test_repr_hides_secret(restorer):
    assert "hunter2" not in repr(restorer) + repr(restorer.restore(TAG))
