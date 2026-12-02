"""Chunked AES-256-GCM streaming (STREAM construction), see docs/FORMAT.md section 4."""

from __future__ import annotations

from typing import BinaryIO, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import AuthenticationError, PowerlockError
from .format import METADATA_SIZE, TAG_SIZE, Header

_MAX_COUNTER = (1 << 32) - 1


def _nonce(prefix: bytes, counter: int, last: bool) -> bytes:
    return prefix + counter.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def _read_exact(f: BinaryIO, n: int) -> bytes:
    parts = []
    remaining = n
    while remaining:
        block = f.read(remaining)
        if not block:
            break
        parts.append(block)
        remaining -= len(block)
    return b"".join(parts)


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    header: Header,
    key: bytes,
    *,
    metadata: Optional[bytes] = None,
) -> int:
    """Encrypt ``src`` into ``dst`` (the header itself is NOT written here).

    Returns the number of plaintext bytes read from ``src``.
    """
    if header.has_metadata != (metadata is not None):
        raise PowerlockError("Metadata block must be given exactly when the header flag is set")
    aead = AESGCM(key)
    aad = header.encode()
    counter = 0
    if metadata is not None:
        if len(metadata) != METADATA_SIZE:
            raise PowerlockError("Metadata block has the wrong size")
        dst.write(aead.encrypt(_nonce(header.nonce_prefix, counter, False), metadata, aad))
        counter += 1

    size = header.chunk_size
    total = 0
    current = _read_exact(src, size)
    while True:
        following = _read_exact(src, size) if len(current) == size else b""
        last = not following
        if counter > _MAX_COUNTER:
            raise PowerlockError("File too large for this chunk size")
        dst.write(aead.encrypt(_nonce(header.nonce_prefix, counter, last), current, aad))
        total += len(current)
        counter += 1
        if last:
            return total
        current = following


def decrypt_stream(
    src: BinaryIO, dst: BinaryIO, header: Header, key: bytes
) -> Tuple[Optional[bytes], int]:
    """Decrypt the body of a v3 file (``src`` positioned just after the header).

    Returns ``(metadata_block_or_None, plaintext_bytes)``. Raises
    :class:`AuthenticationError` on any tag failure, truncation or extra data.
    Output written before the error must be discarded by the caller.
    """
    aead = AESGCM(key)
    aad = header.encode()
    counter = 0
    metadata = None
    try:
        if header.has_metadata:
            block = _read_exact(src, METADATA_SIZE + TAG_SIZE)
            if len(block) != METADATA_SIZE + TAG_SIZE:
                raise AuthenticationError()
            metadata = aead.decrypt(_nonce(header.nonce_prefix, counter, False), block, aad)
            counter += 1

        enc_size = header.chunk_size + TAG_SIZE
        current = _read_exact(src, enc_size)
        total = 0
        while True:
            if len(current) < TAG_SIZE:
                raise AuthenticationError()
            following = _read_exact(src, enc_size) if len(current) == enc_size else b""
            last = not following
            if counter > _MAX_COUNTER:
                raise AuthenticationError()
            plain = aead.decrypt(_nonce(header.nonce_prefix, counter, last), current, aad)
            dst.write(plain)
            total += len(plain)
            counter += 1
            if last:
                return metadata, total
            current = following
    except InvalidTag:
        raise AuthenticationError() from None
