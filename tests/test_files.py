import os
import stat

import pytest

from powerlock import (
    AuthenticationError,
    FormatError,
    PowerlockError,
    decrypt_file,
    encrypt_file,
    is_v3_file,
)

CHUNK16 = 16


def write(path, data):
    path.write_bytes(data)
    return path


def test_roundtrip(tmp_path, password, fast_kdf):
    src = write(tmp_path / "a.bin", os.urandom(200_000))
    enc = encrypt_file(src, tmp_path / "a.bin.plk", password, kdf=fast_kdf, chunk_log2=CHUNK16)
    assert enc.name == "a.bin.plk" and is_v3_file(enc)
    out = decrypt_file(enc, tmp_path / "back.bin", password)
    assert out.read_bytes() == src.read_bytes()


def test_unicode_password_normalisation(tmp_path, fast_kdf):
    src = write(tmp_path / "a", b"x")
    enc = encrypt_file(src, tmp_path / "a.plk", "zółw-Pass-1!", kdf=fast_kdf)
    out = decrypt_file(enc, tmp_path / "o", "zółw-Pass-1!")
    assert out.read_bytes() == b"x"


def test_wrong_password_leaves_no_output(tmp_path, password, fast_kdf):
    src = write(tmp_path / "a", b"hello")
    enc = encrypt_file(src, tmp_path / "a.plk", password, kdf=fast_kdf)
    before = set(os.listdir(tmp_path))
    with pytest.raises(AuthenticationError):
        decrypt_file(enc, tmp_path / "o", "wrong-password-1")
    assert set(os.listdir(tmp_path)) == before


def test_tampered_file_leaves_no_output(tmp_path, password, fast_kdf):
    src = write(tmp_path / "a", os.urandom(3 * 65536))
    enc = encrypt_file(src, tmp_path / "a.plk", password, kdf=fast_kdf, chunk_log2=16)
    blob = bytearray(enc.read_bytes())
    blob[-5] ^= 1
    bad = write(tmp_path / "bad.plk", bytes(blob))
    before = set(os.listdir(tmp_path))
    with pytest.raises(AuthenticationError):
        decrypt_file(bad, tmp_path / "o", password)
    assert set(os.listdir(tmp_path)) == before  # no partial plaintext, no temp files


def test_does_not_overwrite_without_flag(tmp_path, password, fast_kdf):
    src = write(tmp_path / "a", b"new")
    target = write(tmp_path / "a.plk", b"precious")
    with pytest.raises(FileExistsError):
        encrypt_file(src, target, password, kdf=fast_kdf)
    assert target.read_bytes() == b"precious"
    assert [p for p in os.listdir(tmp_path) if p.startswith(".plk-")] == []
    encrypt_file(src, target, password, kdf=fast_kdf, overwrite=True)
    assert is_v3_file(target)


def test_in_place_encrypt_and_decrypt(tmp_path, password, fast_kdf):
    f = write(tmp_path / "doc.txt", b"plain text")
    encrypt_file(f, f, password, kdf=fast_kdf, overwrite=True)
    assert is_v3_file(f)
    decrypt_file(f, f, password, overwrite=True)
    assert f.read_bytes() == b"plain text"


def test_hidden_name(tmp_path, password, fast_kdf):
    src = write(tmp_path / "Tajne plany.docx", b"top secret")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    enc = encrypt_file(src, out_dir / "ignored", password, hide_name=True, kdf=fast_kdf)
    assert enc.parent == out_dir and enc.suffix == ".plk" and len(enc.stem) == 16
    assert b"Tajne" not in enc.read_bytes()
    restore = tmp_path / "restored"
    restore.mkdir()
    out = decrypt_file(enc, restore, password)
    assert out.name == "Tajne plany.docx" and out.read_bytes() == b"top secret"


def test_decrypt_into_directory_strips_suffix(tmp_path, password, fast_kdf):
    src = write(tmp_path / "a.txt", b"1")
    enc = encrypt_file(src, tmp_path / "a.txt.plk", password, kdf=fast_kdf)
    d = tmp_path / "d"
    d.mkdir()
    assert decrypt_file(enc, d, password).name == "a.txt"


def test_output_permissions_private(tmp_path, password, fast_kdf):
    src = write(tmp_path / "a", b"1")
    enc = encrypt_file(src, tmp_path / "a.plk", password, kdf=fast_kdf)
    if os.name == "posix":
        assert stat.S_IMODE(enc.stat().st_mode) == 0o600


def test_missing_input(tmp_path, password):
    with pytest.raises(FileNotFoundError):
        encrypt_file(tmp_path / "nope", tmp_path / "x", password)


def test_not_a_powerlock_file_is_treated_as_legacy_and_rejected(tmp_path, password):
    junk = write(tmp_path / "junk", os.urandom(500))
    with pytest.raises((AuthenticationError, FormatError)):
        decrypt_file(junk, tmp_path / "o", password)


def test_directory_key_file_rejected_standalone(tmp_path, password):
    from powerlock.format import KDF_DIRKEY, Header

    h = Header(KDF_DIRKEY, 0, 16, b"s" * 16, b"p" * 7)
    f = write(tmp_path / "x.plk", h.encode() + b"\x00" * 32)
    with pytest.raises(FormatError):
        decrypt_file(f, tmp_path / "o", password)


def test_input_changing_during_encryption_detected(tmp_path, password, fast_kdf, monkeypatch):
    import powerlock.files as files_mod

    src = write(tmp_path / "a", b"abc")
    real = files_mod.encrypt_stream

    def fake(fin, fout, header, key, metadata=None):
        real(fin, fout, header, key, metadata=metadata)
        return 999  # pretend a different number of bytes was read

    monkeypatch.setattr(files_mod, "encrypt_stream", fake)
    with pytest.raises(PowerlockError):
        encrypt_file(src, tmp_path / "a.plk", password, kdf=fast_kdf)
    assert not (tmp_path / "a.plk").exists()
    assert [p for p in os.listdir(tmp_path) if p.startswith(".plk-")] == []
