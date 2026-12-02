"""File-level API: atomic encrypt/decrypt of a single file."""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path
from typing import BinaryIO, Union

from . import legacy_v2
from .errors import FormatError, PowerlockError
from .format import (
    DEFAULT_CHUNK_LOG2,
    FLAG_METADATA,
    KDF_ARGON2ID,
    MAGIC,
    NONCE_PREFIX_SIZE,
    SALT_SIZE,
    Header,
    KdfParams,
    decode_metadata,
    encode_metadata,
    read_header,
    safe_name,
)
from .kdf import derive_key
from .stream import decrypt_stream, encrypt_stream

PathLike = Union[str, "os.PathLike[str]"]
SUFFIX = ".plk"


class _TempOutput:
    """Temporary file in the destination directory, published atomically or discarded."""

    def __init__(self, directory: Path) -> None:
        fd, name = tempfile.mkstemp(prefix=".plk-", suffix=".tmp", dir=str(directory))
        self.path = Path(name)
        self.file: BinaryIO = os.fdopen(fd, "wb")
        self._done = False

    def commit(self, final: Path, overwrite: bool) -> None:
        self.file.flush()
        os.fsync(self.file.fileno())
        self.file.close()
        try:
            if overwrite:
                os.replace(self.path, final)
            else:
                try:
                    os.link(self.path, final)
                except FileExistsError:
                    raise
                except OSError:
                    # Filesystem without hard links: fall back to a check-then-rename.
                    if final.exists():
                        raise FileExistsError(str(final)) from None
                    os.replace(self.path, final)
                    self._done = True
                    return
                os.unlink(self.path)
            self._done = True
        finally:
            if not self._done:
                self.discard()

    def discard(self) -> None:
        self._done = True
        try:
            self.file.close()
        except OSError:
            pass
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def encrypt_file(
    src: PathLike,
    dst: PathLike,
    password: str,
    *,
    hide_name: bool = False,
    overwrite: bool = False,
    kdf: KdfParams = KdfParams(),
    chunk_log2: int = DEFAULT_CHUNK_LOG2,
) -> Path:
    """Encrypt ``src`` into a v3 file and return the path written.

    With ``hide_name`` the original name is stored inside the encrypted file and the
    output gets a random name ``<16 hex>.plk`` in the directory of ``dst``.
    """
    src_path, dst_path = Path(src), Path(dst)
    if not src_path.is_file():
        raise FileNotFoundError(str(src_path))
    size = src_path.stat().st_size
    if hide_name:
        dst_path = dst_path.parent / (secrets.token_hex(8) + SUFFIX)

    header = Header(
        KDF_ARGON2ID,
        FLAG_METADATA if hide_name else 0,
        chunk_log2,
        os.urandom(SALT_SIZE),
        os.urandom(NONCE_PREFIX_SIZE),
        kdf,
    )
    key = derive_key(header, password)
    metadata = encode_metadata(src_path.name, size) if hide_name else None

    out = _TempOutput(dst_path.parent)
    try:
        out.file.write(header.encode())
        with open(src_path, "rb") as fin:
            written = encrypt_stream(fin, out.file, header, key, metadata=metadata)
        if written != size:
            raise PowerlockError("The input file changed while it was being encrypted")
        out.commit(dst_path, overwrite)
    except BaseException:
        out.discard()
        raise
    return dst_path


def is_v3_file(path: PathLike) -> bool:
    """True if the file starts with the Powerlock v3 magic."""
    with open(path, "rb") as f:
        return f.read(len(MAGIC)) == MAGIC


def decrypt_file(
    src: PathLike,
    dst: PathLike,
    password: str,
    *,
    overwrite: bool = False,
    legacy: bool = False,
    legacy_encrypted_name: bool = False,
) -> Path:
    """Decrypt ``src`` (v3, or v2 when it has no v3 magic or ``legacy`` is set).

    If ``dst`` is an existing directory the output name is taken from the stored
    metadata (v3 ``hide_name`` files), from the v2 encrypted name when
    ``legacy_encrypted_name`` is set, or from ``src`` without its suffix.
    Returns the path written.
    """
    src_path, dst_path = Path(src), Path(dst)
    if legacy or not is_v3_file(src_path):
        return _decrypt_legacy(src_path, dst_path, password, overwrite, legacy_encrypted_name)

    directory = dst_path if dst_path.is_dir() else dst_path.parent
    out = None
    try:
        with open(src_path, "rb") as fin:
            header = read_header(fin)
            if header.kdf_id != KDF_ARGON2ID:
                raise FormatError("This file belongs to an encrypted directory")
            key = derive_key(header, password)
            out = _TempOutput(directory)
            meta_block, written = decrypt_stream(fin, out.file, header, key)
        final = dst_path
        if meta_block is not None:
            name, size = decode_metadata(meta_block)
            if size != written:
                raise FormatError("Stored size does not match the decrypted data")
            if dst_path.is_dir():
                final = dst_path / name
        elif dst_path.is_dir():
            final = dst_path / _plain_name(src_path.name)
        out.commit(final, overwrite)
    except BaseException:
        if out is not None:
            out.discard()
        raise
    return final


def _plain_name(name: str) -> str:
    return name[: -len(SUFFIX)] if name.endswith(SUFFIX) and len(name) > len(SUFFIX) else name + ".dec"


def _decrypt_legacy(
    src: Path, dst: Path, password: str, overwrite: bool, encrypted_name: bool
) -> Path:
    data = src.read_bytes()
    plain = legacy_v2.decrypt_v2(data, password)
    final = dst
    if dst.is_dir():
        if encrypted_name:
            final = dst / legacy_v2.decrypt_v2_name(src.name, data, password)
        else:
            name = src.name[:-4] if src.name.endswith(".enc") and len(src.name) > 4 else src.name
            final = dst / safe_name(name + (".dec" if name == src.name else ""))
    out = _TempOutput(final.parent)
    try:
        out.file.write(plain)
        out.commit(final, overwrite)
    except BaseException:
        out.discard()
        raise
    return final
