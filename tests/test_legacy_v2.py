import hashlib
import json
from pathlib import Path

import pytest

from powerlock import AuthenticationError, FormatError, decrypt_file
from powerlock.legacy_v2 import decrypt_v2

FIX = Path(__file__).parent / "fixtures" / "v2"
MANIFEST = json.loads((FIX / "manifest.json").read_text(encoding="utf-8"))
PLAIN = [k for k in MANIFEST if not k.startswith("named/")]
NAMED = [k for k in MANIFEST if k.startswith("named/")]


@pytest.mark.parametrize("name", PLAIN)
def test_files_from_2_0_1_still_decrypt(name, tmp_path):
    info = MANIFEST[name]
    out = decrypt_file(FIX / name, tmp_path / "out", info["password"])
    data = out.read_bytes()
    assert len(data) == info["size"]
    assert hashlib.sha256(data).hexdigest() == info["sha256"]


@pytest.mark.parametrize("name", PLAIN)
def test_wrong_password_rejected(name, tmp_path):
    with pytest.raises(AuthenticationError):
        decrypt_file(FIX / name, tmp_path / "out", "Wrong-Pass-999!")
    assert list(tmp_path.iterdir()) == []


def test_byte_flips_in_small_v2_file_detected_except_iv():
    """v2 authenticates only the ciphertext, so a modified IV goes unnoticed.

    This is the known weakness of the 2.x format (fixed in v3, where the header is
    authenticated). The test pins the behaviour: every other byte must be detected.
    """
    data = (FIX / "one_byte.enc").read_bytes()
    pw = MANIFEST["one_byte.enc"]["password"]
    iv = range(16, 32)
    undetected = []
    for i in range(len(data)):
        broken = bytearray(data)
        broken[i] ^= 1
        try:
            decrypt_v2(bytes(broken), pw)
            undetected.append(i)
        except (AuthenticationError, FormatError):
            pass
    assert set(undetected) <= set(iv)


def test_truncated_v2_rejected():
    data = (FIX / "text_4097.enc").read_bytes()
    pw = MANIFEST["text_4097.enc"]["password"]
    for cut in (10, 63, len(data) - 1, len(data) - 16):
        with pytest.raises((AuthenticationError, FormatError)):
            decrypt_v2(data[:cut], pw)


@pytest.mark.parametrize("name", NAMED)
def test_encrypted_name_from_2_0_1(name, tmp_path):
    info = MANIFEST[name]
    out_dir = tmp_path / "o"
    out_dir.mkdir()
    out = decrypt_file(FIX / name, out_dir, info["password"], legacy_encrypted_name=True)
    assert out.name == info["original_name"]
    assert hashlib.sha256(out.read_bytes()).hexdigest() == info["sha256"]
