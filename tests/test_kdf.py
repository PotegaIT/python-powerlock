import pytest

from powerlock import KdfParams
from powerlock.kdf import (
    _argon2id_cffi,
    _argon2id_cryptography,
    argon2id,
    available_backends,
    hkdf_file_key,
    normalize_password,
)

# RFC 9106, section 5.3 (Argon2id test vector).
RFC_TAG = bytes.fromhex(
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
)


def test_rfc9106_argon2id_vector():
    if "cryptography" not in available_backends():
        pytest.skip("cryptography without Argon2id")
    tag = _argon2id_cryptography(
        b"\x01" * 32, b"\x02" * 16, KdfParams(m_kib=32, t=3, p=4), secret=b"\x03" * 8, ad=b"\x04" * 12
    )
    assert tag == RFC_TAG


def test_backends_agree():
    if set(available_backends()) != {"argon2-cffi", "cryptography"}:
        pytest.skip("needs both Argon2 backends")
    params = KdfParams(m_kib=256, t=2, p=2)
    assert _argon2id_cffi(b"pw", b"s" * 16, params) == _argon2id_cryptography(
        b"pw", b"s" * 16, params
    )


def test_argon2id_depends_on_every_input():
    base = argon2id(b"pw", b"s" * 16, KdfParams(64, 1, 1))
    assert len(base) == 32
    assert argon2id(b"pw2", b"s" * 16, KdfParams(64, 1, 1)) != base
    assert argon2id(b"pw", b"t" * 16, KdfParams(64, 1, 1)) != base
    assert argon2id(b"pw", b"s" * 16, KdfParams(64, 2, 1)) != base


def test_password_normalisation_nfc():
    composed = "zółw"            # precomposed o-acute
    decomposed = "zółw"          # o + combining acute
    assert normalize_password(composed) == normalize_password(decomposed)


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        normalize_password("")


def test_hkdf_file_key_is_salted_and_32_bytes():
    a = hkdf_file_key(b"k" * 32, b"a" * 16)
    assert len(a) == 32
    assert a != hkdf_file_key(b"k" * 32, b"b" * 16)
    assert a != hkdf_file_key(b"j" * 32, b"a" * 16)
