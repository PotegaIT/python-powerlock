import json
from pathlib import Path

import pytest

from powerlock.cli import EXIT_AUTH, EXIT_ERROR, EXIT_OK, EXIT_USAGE, main

PW = "Correct-Horse-9!"
FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def pwfile(tmp_path):
    f = tmp_path / "pw.txt"
    f.write_text(PW + "\n", encoding="utf-8")
    return str(f)


def run(fast_kdf, *argv):
    return main(list(argv), kdf=fast_kdf)


def test_file_roundtrip(tmp_path, pwfile, fast_kdf):
    src = tmp_path / "a.txt"
    src.write_text("hello")
    assert run(fast_kdf, "encrypt", str(src), str(tmp_path / "a.plk"), "--password-file", pwfile) == EXIT_OK
    assert run(fast_kdf, "decrypt", str(tmp_path / "a.plk"), str(tmp_path / "b.txt"), "--password-file", pwfile) == EXIT_OK
    assert (tmp_path / "b.txt").read_text() == "hello"


def test_directory_roundtrip(tmp_path, pwfile, fast_kdf):
    src = tmp_path / "d"
    (src / "x").mkdir(parents=True)
    (src / "x" / "f").write_text("1")
    assert run(fast_kdf, "encrypt", str(src), str(tmp_path / "e"), "--password-file", pwfile) == EXIT_OK
    assert run(fast_kdf, "decrypt", str(tmp_path / "e"), str(tmp_path / "o"), "--password-file", pwfile) == EXIT_OK
    assert (tmp_path / "o" / "x" / "f").read_text() == "1"


def test_exit_codes(tmp_path, pwfile, fast_kdf):
    src = tmp_path / "a.txt"
    src.write_text("hello")
    enc = tmp_path / "a.plk"
    run(fast_kdf, "encrypt", str(src), str(enc), "--password-file", pwfile)
    bad = tmp_path / "bad"
    bad.write_text("Another-Pass-123!\n")
    assert run(fast_kdf, "decrypt", str(enc), str(tmp_path / "o"), "--password-file", str(bad)) == EXIT_AUTH
    assert run(fast_kdf, "encrypt", str(src), str(enc), "--password-file", pwfile) == EXIT_ERROR  # exists
    assert run(fast_kdf, "encrypt", str(tmp_path / "none"), str(tmp_path / "x"), "--password-file", pwfile) == EXIT_ERROR
    with pytest.raises(SystemExit) as e:
        main(["bogus"], kdf=fast_kdf)
    assert e.value.code == EXIT_USAGE


def test_weak_password_rejected_unless_allowed(tmp_path, fast_kdf):
    src = tmp_path / "a.txt"
    src.write_text("x")
    weak = tmp_path / "weak"
    weak.write_text("short\n")
    args = ["encrypt", str(src), str(tmp_path / "a.plk"), "--password-file", str(weak)]
    assert run(fast_kdf, *args) == EXIT_USAGE
    assert not (tmp_path / "a.plk").exists()
    assert run(fast_kdf, *args, "--allow-weak") == EXIT_OK


def test_legacy_flags(tmp_path, pwfile, fast_kdf):
    src = tmp_path / "a.txt"
    src.write_text("legacy")
    assert run(fast_kdf, "-e", str(src), str(tmp_path / "a.plk"), "--password-file", pwfile) == EXIT_OK
    assert run(fast_kdf, "-d", str(tmp_path / "a.plk"), str(tmp_path / "o.txt"), "--password-file", pwfile) == EXIT_OK
    assert (tmp_path / "o.txt").read_text() == "legacy"


def test_decrypt_v2_and_migrate(tmp_path, fast_kdf):
    info = json.loads((FIX / "v2" / "manifest.json").read_text(encoding="utf-8"))["text_4097.enc"]
    pw = tmp_path / "pw"
    pw.write_text(info["password"] + "\n")
    v2 = str(FIX / "v2" / "text_4097.enc")
    assert run(fast_kdf, "decrypt", v2, str(tmp_path / "plain"), "--password-file", str(pw)) == EXIT_OK
    assert run(fast_kdf, "migrate", v2, str(tmp_path / "n.plk"), "--password-file", str(pw)) == EXIT_OK
    assert run(fast_kdf, "decrypt", str(tmp_path / "n.plk"), str(tmp_path / "p2"), "--password-file", str(pw)) == EXIT_OK
    assert (tmp_path / "plain").read_bytes() == (tmp_path / "p2").read_bytes()


def test_info(tmp_path, pwfile, fast_kdf, capsys):
    src = tmp_path / "a.txt"
    src.write_text("x")
    run(fast_kdf, "encrypt", str(src), str(tmp_path / "a.plk"), "--password-file", pwfile)
    capsys.readouterr()
    assert run(fast_kdf, "info", str(tmp_path / "a.plk")) == EXIT_OK
    assert "Powerlock v3 file" in capsys.readouterr().out


def test_password_not_printed(tmp_path, pwfile, fast_kdf, capsys):
    src = tmp_path / "a.txt"
    src.write_text("x")
    run(fast_kdf, "encrypt", str(src), str(tmp_path / "a.plk"), "--password-file", pwfile)
    out = capsys.readouterr()
    assert PW not in out.out + out.err
