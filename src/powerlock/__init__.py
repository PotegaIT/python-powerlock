"""Powerlock: file encryption with AES-256-GCM and Argon2id."""

from .__about__ import __version__
from .errors import AuthenticationError, FormatError, PowerlockError
from .files import decrypt_file, encrypt_file, is_v3_file
from .format import KdfParams

__all__ = [
    "AuthenticationError",
    "FormatError",
    "KdfParams",
    "PowerlockError",
    "__version__",
    "decrypt_file",
    "encrypt_file",
    "is_v3_file",
]
