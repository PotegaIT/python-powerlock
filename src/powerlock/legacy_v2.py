"""Read-only support for files written by Powerlock 2.x (AES-256-CBC + HMAC, no header)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .errors import AuthenticationError, FormatError
from .format import safe_name

SALT_SIZE = 16
IV_SIZE = 16
MAC_SIZE = 32
ITERATIONS = 100_000
_MIN_SIZE = SALT_SIZE + IV_SIZE + MAC_SIZE + 16


def _derive(password: str, salt: bytes):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=64, salt=salt, iterations=ITERATIONS)
    material = kdf.derive(password.encode("utf-8"))
    return material[:32], material[32:]


def decrypt_v2(data: bytes, password: str) -> bytes:
    """Decrypt the full contents of a v2 file; raise on wrong password or tampering."""
    if len(data) < _MIN_SIZE:
        raise FormatError("File too short to be a Powerlock 2.x file")
    salt = data[:SALT_SIZE]
    iv = data[SALT_SIZE : SALT_SIZE + IV_SIZE]
    mac = data[SALT_SIZE + IV_SIZE : SALT_SIZE + IV_SIZE + MAC_SIZE]
    ciphertext = data[SALT_SIZE + IV_SIZE + MAC_SIZE :]
    if len(ciphertext) % 16:
        raise FormatError("Corrupted Powerlock 2.x file")
    key, mac_key = _derive(password, salt)
    expected = hmac.new(mac_key, ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise AuthenticationError()
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    pad = padded[-1]
    if not (1 <= pad <= 16) or padded[-pad:] != bytes([pad]) * pad:
        raise AuthenticationError()
    return padded[:-pad]


def decrypt_v2_name(encoded_name: str, data: bytes, password: str) -> str:
    """Recover the original file name of a file saved by 2.x with ``-et`` (AES-ECB name)."""
    if len(data) < SALT_SIZE:
        raise FormatError("File too short to be a Powerlock 2.x file")
    key, _ = _derive(password, data[:SALT_SIZE])
    try:
        raw = base64.urlsafe_b64decode(encoded_name.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError):
        raise FormatError("File name is not a Powerlock 2.x encrypted name") from None
    if not raw or len(raw) % 16:
        raise FormatError("File name is not a Powerlock 2.x encrypted name")
    padded = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = padded.update(raw) + padded.finalize()
    pad = padded[-1]
    if not (1 <= pad <= 16):
        raise AuthenticationError()
    try:
        return safe_name(padded[:-pad].decode("utf-8"))
    except UnicodeDecodeError:
        raise AuthenticationError() from None
