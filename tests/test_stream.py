import io
import os

import pytest

from powerlock.errors import AuthenticationError, PowerlockError
from powerlock.format import (
    FLAG_METADATA,
    KDF_ARGON2ID,
    METADATA_SIZE,
    TAG_SIZE,
    Header,
    KdfParams,
    encode_metadata,
)
from powerlock.stream import decrypt_stream, encrypt_stream

KEY = bytes(range(32))
CHUNK = 1 << 16
PREFIX = b"\x07" * 7


def header(flags=0):
    return Header(KDF_ARGON2ID, flags, 16, b"\x09" * 16, PREFIX, KdfParams(64, 1, 1))


def seal(plain, flags=0, name="n.txt"):
    h = header(flags)
    out = io.BytesIO()
    out.write(h.encode())
    md = encode_metadata(name, len(plain)) if flags & FLAG_METADATA else None
    n = encrypt_stream(io.BytesIO(plain), out, h, KEY, metadata=md)
    assert n == len(plain)
    return h, out.getvalue()


def open_(blob, key=KEY):
    from powerlock.format import read_header

    f = io.BytesIO(blob)
    h = read_header(f)
    out = io.BytesIO()
    md, n = decrypt_stream(f, out, h, key)
    return md, n, out.getvalue()


SIZES = [0, 1, 15, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 5, 3 * CHUNK - 1]


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("flags", [0, FLAG_METADATA])
def test_roundtrip(size, flags):
    plain = os.urandom(size)
    h, blob = seal(plain, flags)
    md, n, got = open_(blob)
    assert got == plain and n == size
    assert (md is not None) == bool(flags)
    # exact ciphertext length: header + metadata + data + one tag per data chunk
    chunks = max(1, -(-size // CHUNK))
    extra = (METADATA_SIZE + TAG_SIZE) if flags else 0
    assert len(blob) == len(h.encode()) + extra + size + chunks * TAG_SIZE


def test_wrong_key_fails():
    _, blob = seal(b"secret")
    with pytest.raises(AuthenticationError):
        open_(blob, key=bytes(32))


@pytest.mark.parametrize("flags", [0, FLAG_METADATA])
def test_every_single_byte_flip_is_detected_small_file(flags):
    _, blob = seal(os.urandom(300), flags)
    for i in range(len(blob)):
        broken = bytearray(blob)
        broken[i] ^= 0x01
        with pytest.raises(PowerlockError):
            open_(bytes(broken))


def test_flips_across_a_multi_chunk_file():
    h, blob = seal(os.urandom(2 * CHUNK + 100))
    for pos in (len(h.encode()), len(h.encode()) + CHUNK, len(blob) - 1, len(blob) // 2):
        broken = bytearray(blob)
        broken[pos] ^= 0x80
        with pytest.raises(AuthenticationError):
            open_(bytes(broken))


def test_truncation_at_chunk_boundary_detected():
    h, blob = seal(os.urandom(3 * CHUNK))
    hl = len(h.encode())
    one = CHUNK + TAG_SIZE
    for keep in (1, 2):
        with pytest.raises(AuthenticationError):
            open_(blob[: hl + keep * one])


def test_truncation_anywhere_detected():
    h, blob = seal(os.urandom(CHUNK + 50))
    for cut in (len(blob) - 1, len(blob) - TAG_SIZE, len(h.encode()) + 5, len(h.encode())):
        with pytest.raises(PowerlockError):
            open_(blob[:cut])


def test_appended_data_and_duplicated_chunk_detected():
    h, blob = seal(os.urandom(2 * CHUNK))
    hl, one = len(h.encode()), CHUNK + TAG_SIZE
    with pytest.raises(AuthenticationError):
        open_(blob + blob[hl : hl + one])
    with pytest.raises(AuthenticationError):
        open_(blob + b"\x00")


def test_swapped_and_dropped_chunks_detected():
    h, blob = seal(os.urandom(3 * CHUNK))
    hl, one = len(h.encode()), CHUNK + TAG_SIZE
    c = [blob[hl + i * one : hl + (i + 1) * one] for i in range(3)]
    with pytest.raises(AuthenticationError):
        open_(blob[:hl] + c[1] + c[0] + c[2])
    with pytest.raises(AuthenticationError):
        open_(blob[:hl] + c[1] + c[2])


def test_metadata_flag_mismatch_rejected():
    h = header(FLAG_METADATA)
    with pytest.raises(PowerlockError):
        encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), h, KEY, metadata=None)
    with pytest.raises(PowerlockError):
        encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), header(0), KEY, metadata=b"\0" * 512)


def test_nonces_unique_and_last_flagged():
    from powerlock.stream import _nonce

    seen = {_nonce(PREFIX, i, False) for i in range(1000)}
    assert len(seen) == 1000
    assert _nonce(PREFIX, 5, True) != _nonce(PREFIX, 5, False)
    assert len(_nonce(PREFIX, 0, True)) == 12


def test_flag_cleared_on_header_breaks_decryption():
    # Header is authenticated data: removing the metadata flag cannot go unnoticed.
    _, blob = seal(b"data", FLAG_METADATA)
    broken = bytearray(blob)
    broken[5] = 0
    with pytest.raises(PowerlockError):
        open_(bytes(broken))
