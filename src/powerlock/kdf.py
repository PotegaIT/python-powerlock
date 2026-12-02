"""Key derivation: Argon2id from a password, HKDF-SHA256 from a directory key."""

from __future__ import annotations

import unicodedata

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .format import KDF_ARGON2ID, KEY_SIZE, Header, KdfParams

HKDF_INFO = b"powerlock-v3-file"


def normalize_password(password: str) -> bytes:
    """NFC-normalise and UTF-8 encode a password (the form fed to Argon2id)."""
    if not password:
        raise ValueError("Password must not be empty")
    return unicodedata.normalize("NFC", password).encode("utf-8")


def _argon2id_cffi(password: bytes, salt: bytes, kdf: KdfParams) -> bytes:
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=kdf.t,
        memory_cost=kdf.m_kib,
        parallelism=kdf.p,
        hash_len=KEY_SIZE,
        type=Type.ID,
        version=19,
    )


def _argon2id_cryptography(
    password: bytes, salt: bytes, kdf: KdfParams, secret: bytes = b"", ad: bytes = b""
) -> bytes:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    return Argon2id(
        salt=salt,
        length=KEY_SIZE,
        iterations=kdf.t,
        lanes=kdf.p,
        memory_cost=kdf.m_kib,
        ad=ad or None,
        secret=secret or None,
    ).derive(password)


def available_backends() -> list:
    """Names of the Argon2id implementations importable in this environment."""
    found = []
    try:
        import argon2.low_level  # noqa: F401

        found.append("argon2-cffi")
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: F401

        found.append("cryptography")
    except ImportError:
        pass
    return found


def argon2id(password: bytes, salt: bytes, kdf: KdfParams) -> bytes:
    """Argon2id (v1.3) with a 32-byte output, using the first available backend."""
    try:
        return _argon2id_cffi(password, salt, kdf)
    except ImportError:
        pass
    try:
        return _argon2id_cryptography(password, salt, kdf)
    except ImportError:
        raise RuntimeError(
            "No Argon2id implementation found: install argon2-cffi or cryptography>=44"
        ) from None


def hkdf_file_key(dirkey: bytes, file_salt: bytes) -> bytes:
    """Per-file key for files that belong to an encrypted directory."""
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=file_salt, info=HKDF_INFO).derive(
        dirkey
    )


def derive_key(header: Header, password: str) -> bytes:
    """Derive the file key for a ``KDF_ARGON2ID`` header from the password."""
    if header.kdf_id != KDF_ARGON2ID or header.kdf is None:
        raise ValueError("derive_key needs an Argon2id header")
    return argon2id(normalize_password(password), header.salt, header.kdf)
