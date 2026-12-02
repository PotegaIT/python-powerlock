import pytest

from powerlock import AuthenticationError
from powerlock.gui_core import DECRYPT, ENCRYPT, Job, run, validate

PW = "Correct-Horse-9!"


def job(op, src, out, pw=PW, confirm=None, **kw):
    return Job(op, str(src), str(out), pw, PW if confirm is None else confirm, **kw)


def test_validate_messages(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("x")
    assert validate(job(ENCRYPT, f, tmp_path)) is None
    assert "required" in validate(job(ENCRYPT, "", tmp_path))
    assert "does not exist" in validate(job(ENCRYPT, tmp_path / "no", tmp_path))
    assert "output folder" in validate(job(ENCRYPT, f, tmp_path / "no"))
    assert "do not match" in validate(job(ENCRYPT, f, tmp_path, confirm="other"))
    assert "too weak" in validate(job(ENCRYPT, f, tmp_path, pw="short", confirm="short"))
    assert validate(job(ENCRYPT, f, tmp_path, pw="short", confirm="short", allow_weak=True)) is None
    assert validate(job(DECRYPT, f, tmp_path, pw="short")) is None  # no policy on decrypt


@pytest.mark.parametrize("hide", [False, True])
def test_file_roundtrip(tmp_path, fast_kdf, hide):
    src = tmp_path / "doc.txt"
    src.write_text("secret")
    enc, dec = tmp_path / "enc", tmp_path / "dec"
    enc.mkdir()
    dec.mkdir()
    run(job(ENCRYPT, src, enc, hide_names=hide), fast_kdf)
    (stored,) = list(enc.iterdir())
    assert (stored.name == "doc.txt.plk") != hide
    run(job(DECRYPT, stored, dec), fast_kdf)
    assert (dec / "doc.txt").read_text() == "secret"


def test_directory_roundtrip(tmp_path, fast_kdf):
    src = tmp_path / "proj"
    (src / "sub").mkdir(parents=True)
    (src / "sub" / "f").write_text("1")
    enc, dec = tmp_path / "enc", tmp_path / "dec"
    enc.mkdir()
    dec.mkdir()
    msg = run(job(ENCRYPT, src, enc), fast_kdf)
    assert "1 file(s)" in msg and (enc / "proj.plk").is_dir()
    run(job(DECRYPT, enc / "proj.plk", dec), fast_kdf)
    assert (dec / "proj" / "sub" / "f").read_text() == "1"


def test_wrong_password_and_validation_errors(tmp_path, fast_kdf):
    src = tmp_path / "a.txt"
    src.write_text("x")
    out = tmp_path / "o"
    out.mkdir()
    run(job(ENCRYPT, src, out), fast_kdf)
    with pytest.raises(AuthenticationError):
        run(job(DECRYPT, out / "a.txt.plk", tmp_path, pw="Wrong-Pass-999!"), fast_kdf)
    with pytest.raises(ValueError):
        run(job(ENCRYPT, src, out, confirm="x"), fast_kdf)
