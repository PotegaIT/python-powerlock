import io

import pytest

from powerlock.passwords import MIN_LENGTH, PasswordError, password_problems, read_password


def test_policy_is_length_based():
    assert password_problems("Correct-Horse-9!") == []
    assert password_problems("correcthorsebattery") == []  # no character-class rules
    assert password_problems("Ab1!") != []
    assert password_problems("a" * MIN_LENGTH) != []  # too repetitive
    assert len(password_problems("")) >= 1


def test_stdin(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("from-stdin\nsecond line\n"))
    assert read_password(confirm=False, password_stdin=True) == "from-stdin"


def test_file(tmp_path):
    f = tmp_path / "pw"
    f.write_text("from-file\r\nignored\n", encoding="utf-8")
    assert read_password(confirm=False, password_file=str(f)) == "from-file"


def test_prompt_confirmation(monkeypatch):
    answers = iter(["abc", "abc"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    assert read_password(confirm=True) == "abc"
    answers = iter(["abc", "abd"])
    with pytest.raises(PasswordError):
        read_password(confirm=True)


def test_errors(tmp_path, monkeypatch):
    with pytest.raises(PasswordError):
        read_password(confirm=False, password_file=str(tmp_path / "missing"))
    with pytest.raises(PasswordError):
        read_password(confirm=False, password_stdin=True, password_file="x")
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    with pytest.raises(PasswordError):
        read_password(confirm=False, password_stdin=True)
