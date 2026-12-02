import io

import pytest

from powerlock.errors import FormatError
from powerlock.format import (
    FLAG_METADATA,
    KDF_ARGON2ID,
    KDF_DIRKEY,
    METADATA_SIZE,
    Header,
    KdfParams,
    decode_metadata,
    encode_metadata,
    read_header,
)

SALT = bytes(range(16))
PREFIX = bytes(range(100, 107))


def make(kdf_id=KDF_ARGON2ID, flags=0, log2=16, kdf=KdfParams(64, 1, 1)):
    if kdf_id == KDF_DIRKEY:
        kdf = None
    return Header(kdf_id, flags, log2, SALT, PREFIX, kdf)


@pytest.mark.parametrize("kdf_id,length", [(KDF_ARGON2ID, 43), (KDF_DIRKEY, 31)])
def test_roundtrip_and_length(kdf_id, length):
    h = make(kdf_id)
    raw = h.encode()
    assert len(raw) == length
    assert Header.decode(raw) == h
    assert read_header(io.BytesIO(raw + b"body")) == h


def test_known_layout():
    raw = make(flags=FLAG_METADATA, log2=20, kdf=KdfParams(65536, 3, 4)).encode()
    assert raw[:8] == b"PLK3\x01\x01\x14\x00"
    assert raw[8:20] == (65536).to_bytes(4, "big") + (3).to_bytes(4, "big") + (4).to_bytes(4, "big")
    assert raw[20:36] == SALT and raw[36:] == PREFIX


def bad(raw, pos, value):
    b = bytearray(raw)
    b[pos] = value
    return bytes(b)


def test_rejects_malformed_headers():
    raw = make().encode()
    for case in (
        bad(raw, 0, 0x58),        # magic
        bad(raw, 4, 9),           # unknown kdf
        bad(raw, 5, 0x02),        # unknown flag
        bad(raw, 6, 15),          # chunk too small
        bad(raw, 6, 25),          # chunk too large
        bad(raw, 7, 1),           # reserved
        raw[:-1],                 # short
        raw + b"\x00",            # long
    ):
        with pytest.raises(FormatError):
            Header.decode(case)


@pytest.mark.parametrize(
    "params",
    [KdfParams(64, 1, 0), KdfParams(64, 0, 1), KdfParams(4, 1, 1), KdfParams(7, 1, 1) ,
     KdfParams((1 << 20) + 1, 1, 1), KdfParams(64, 11, 1), KdfParams(1024, 1, 17),
     KdfParams(15, 1, 2)],
)
def test_rejects_hostile_argon_params(params):
    with pytest.raises(FormatError):
        make(kdf=params)


def test_weak_params_flagged_not_rejected():
    assert KdfParams(64, 1, 1).is_weak
    assert not KdfParams(65536, 3, 4).is_weak


def test_metadata_roundtrip():
    block = encode_metadata("zażółć.txt", 12345)
    assert len(block) == METADATA_SIZE
    assert decode_metadata(block) == ("zażółć.txt", 12345)


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "a\\b", "a\x00b", "x" * 256])
def test_metadata_rejects_unsafe_names(name):
    with pytest.raises(FormatError):
        encode_metadata(name, 1)


def test_metadata_rejects_nonzero_padding_and_bad_length():
    block = bytearray(encode_metadata("a", 1))
    block[-1] = 1
    with pytest.raises(FormatError):
        decode_metadata(bytes(block))
    with pytest.raises(FormatError):
        decode_metadata(b"\x00" * 10)
    evil = bytearray(METADATA_SIZE)
    evil[0:2] = (3).to_bytes(2, "big")
    evil[2:5] = b"../"
    with pytest.raises(FormatError):
        decode_metadata(bytes(evil))
