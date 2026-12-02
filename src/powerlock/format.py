"""Header and metadata layout of Powerlock v3 files (see docs/FORMAT.md)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Optional, Tuple

from .errors import FormatError

MAGIC = b"PLK3"

KDF_ARGON2ID = 1
KDF_DIRKEY = 2

FLAG_METADATA = 0x01
KNOWN_FLAGS = FLAG_METADATA

CHUNK_LOG2_MIN = 16
CHUNK_LOG2_MAX = 24
DEFAULT_CHUNK_LOG2 = 20

SALT_SIZE = 16
NONCE_PREFIX_SIZE = 7
TAG_SIZE = 16
KEY_SIZE = 32

DEFAULT_M_KIB = 65536
DEFAULT_T = 3
DEFAULT_P = 4
MAX_M_KIB = 1 << 20
MAX_T = 10
MAX_P = 16
WEAK_M_KIB = 19456
WEAK_T = 2

METADATA_SIZE = 512
MAX_NAME_BYTES = 255

_PREFIX = struct.Struct(">4sBBBB")
_ARGON = struct.Struct(">III")
PREFIX_LEN = _PREFIX.size  # 8
HEADER_LEN = {
    KDF_ARGON2ID: PREFIX_LEN + _ARGON.size + SALT_SIZE + NONCE_PREFIX_SIZE,  # 43
    KDF_DIRKEY: PREFIX_LEN + SALT_SIZE + NONCE_PREFIX_SIZE,  # 31
}


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters stored in the header."""

    m_kib: int = DEFAULT_M_KIB
    t: int = DEFAULT_T
    p: int = DEFAULT_P

    def validate(self) -> None:
        if not (1 <= self.p <= MAX_P):
            raise FormatError("Argon2 parallelism out of range")
        if not (1 <= self.t <= MAX_T):
            raise FormatError("Argon2 time cost out of range")
        if self.m_kib < 8 * self.p or self.m_kib > MAX_M_KIB:
            raise FormatError("Argon2 memory cost out of range")

    @property
    def is_weak(self) -> bool:
        return self.m_kib < WEAK_M_KIB or self.t < WEAK_T


@dataclass(frozen=True)
class Header:
    kdf_id: int
    flags: int
    chunk_log2: int
    salt: bytes
    nonce_prefix: bytes
    kdf: Optional[KdfParams] = None  # required for KDF_ARGON2ID

    def __post_init__(self) -> None:
        if self.kdf_id not in HEADER_LEN:
            raise FormatError("Unknown key derivation method")
        if self.flags & ~KNOWN_FLAGS:
            raise FormatError("Unknown header flags")
        if not (CHUNK_LOG2_MIN <= self.chunk_log2 <= CHUNK_LOG2_MAX):
            raise FormatError("Chunk size out of range")
        if len(self.salt) != SALT_SIZE or len(self.nonce_prefix) != NONCE_PREFIX_SIZE:
            raise FormatError("Bad salt or nonce length")
        if self.kdf_id == KDF_ARGON2ID:
            if self.kdf is None:
                raise FormatError("Argon2id parameters missing")
            self.kdf.validate()
        elif self.kdf is not None:
            raise FormatError("Unexpected Argon2id parameters")

    @property
    def chunk_size(self) -> int:
        return 1 << self.chunk_log2

    @property
    def has_metadata(self) -> bool:
        return bool(self.flags & FLAG_METADATA)

    def encode(self) -> bytes:
        out = _PREFIX.pack(MAGIC, self.kdf_id, self.flags, self.chunk_log2, 0)
        if self.kdf_id == KDF_ARGON2ID:
            assert self.kdf is not None
            out += _ARGON.pack(self.kdf.m_kib, self.kdf.t, self.kdf.p)
        return out + self.salt + self.nonce_prefix

    @classmethod
    def decode(cls, data: bytes) -> "Header":
        if len(data) < PREFIX_LEN:
            raise FormatError("File too short")
        magic, kdf_id, flags, chunk_log2, reserved = _PREFIX.unpack_from(data)
        if magic != MAGIC:
            raise FormatError("Not a Powerlock v3 file")
        if reserved != 0:
            raise FormatError("Reserved header byte is not zero")
        expected = HEADER_LEN.get(kdf_id)
        if expected is None:
            raise FormatError("Unknown key derivation method")
        if len(data) != expected:
            raise FormatError("Header has the wrong length")
        pos = PREFIX_LEN
        kdf = None
        if kdf_id == KDF_ARGON2ID:
            kdf = KdfParams(*_ARGON.unpack_from(data, pos))
            pos += _ARGON.size
        salt = data[pos : pos + SALT_SIZE]
        nonce_prefix = data[pos + SALT_SIZE : pos + SALT_SIZE + NONCE_PREFIX_SIZE]
        return cls(kdf_id, flags, chunk_log2, salt, nonce_prefix, kdf)


def read_header(f: BinaryIO) -> Header:
    """Read and validate a header from the current position of ``f``."""
    prefix = f.read(PREFIX_LEN)
    if len(prefix) < PREFIX_LEN:
        raise FormatError("File too short")
    if prefix[:4] != MAGIC:
        raise FormatError("Not a Powerlock v3 file")
    total = HEADER_LEN.get(prefix[4])
    if total is None:
        raise FormatError("Unknown key derivation method")
    rest = f.read(total - PREFIX_LEN)
    if len(rest) != total - PREFIX_LEN:
        raise FormatError("File too short")
    return Header.decode(prefix + rest)


def safe_name(name: str) -> str:
    """Validate a stored file name; raise FormatError unless it is a plain base name."""
    if not name or name in (".", ".."):
        raise FormatError("Invalid stored file name")
    if "/" in name or "\\" in name or "\x00" in name:
        raise FormatError("Invalid stored file name")
    if len(name.encode("utf-8")) > MAX_NAME_BYTES:
        raise FormatError("Stored file name too long")
    return name


def encode_metadata(name: str, size: int) -> bytes:
    """Build the fixed-size (512 B) plaintext of the metadata block."""
    raw = safe_name(name).encode("utf-8")
    body = struct.pack(">H", len(raw)) + raw + struct.pack(">Q", size)
    return body + b"\x00" * (METADATA_SIZE - len(body))


def decode_metadata(block: bytes) -> Tuple[str, int]:
    """Parse the metadata block; return ``(name, size)``."""
    if len(block) != METADATA_SIZE:
        raise FormatError("Bad metadata block")
    (name_len,) = struct.unpack_from(">H", block)
    if not (1 <= name_len <= MAX_NAME_BYTES) or 2 + name_len + 8 > METADATA_SIZE:
        raise FormatError("Bad metadata block")
    end = 2 + name_len
    try:
        name = block[2:end].decode("utf-8")
    except UnicodeDecodeError:
        raise FormatError("Bad metadata block") from None
    (size,) = struct.unpack_from(">Q", block, end)
    if any(block[end + 8 :]):
        raise FormatError("Bad metadata padding")
    return safe_name(name), size
