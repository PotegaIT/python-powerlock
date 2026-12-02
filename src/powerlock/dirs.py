"""Directory encryption (docs/FORMAT.md section 7) and migration of 2.x directories."""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, Dict, List, Tuple

from . import legacy_v2
from .errors import FormatError, PowerlockError
from .files import PathLike, _HashSink
from .format import (
    DEFAULT_CHUNK_LOG2,
    KDF_ARGON2ID,
    KDF_DIRKEY,
    NONCE_PREFIX_SIZE,
    SALT_SIZE,
    Header,
    KdfParams,
    read_header,
)
from .kdf import derive_key, hkdf_file_key
from .stream import decrypt_stream, encrypt_stream

MANIFEST_NAME = ".powerlock-dir"
MANIFEST_CHUNK_LOG2 = 20
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
SUFFIX = ".plk"

Opener = Callable[[], Tuple[BinaryIO, int]]


class _HashReader:
    """Reader wrapper that hashes everything read through it."""

    def __init__(self, f: BinaryIO) -> None:
        self._f = f
        self.sha = hashlib.sha256()

    def read(self, n: int = -1) -> bytes:
        data = self._f.read(n)
        self.sha.update(data)
        return data


@dataclass
class DirResult:
    """Outcome of a directory operation."""

    files: int = 0
    skipped: List[str] = field(default_factory=list)  # symlinks and special files
    extra: List[str] = field(default_factory=list)  # files not listed in the manifest


def check_rel(path: str) -> str:
    """Validate a relative POSIX path from a manifest; raise FormatError if unsafe."""
    if not path or len(path.encode("utf-8")) > 4096:
        raise FormatError("Invalid path in manifest")
    if path.startswith("/") or "\\" in path or "\x00" in path or (len(path) > 1 and path[1] == ":"):
        raise FormatError("Invalid path in manifest")
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise FormatError("Invalid path in manifest")
    return path


def _inside(child: Path, parent: Path) -> bool:
    c = os.path.normcase(os.path.realpath(child))
    p = os.path.normcase(os.path.realpath(parent))
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:  # Windows: paths on different drives cannot be nested
        return False


def _prepare_destination(dst: Path) -> None:
    if dst.exists():
        if not dst.is_dir() or any(dst.iterdir()):
            raise FileExistsError(f"{dst} exists and is not an empty directory")
    dst.parent.mkdir(parents=True, exist_ok=True)


def _publish_tree(tmp: Path, dst: Path) -> None:
    if os.name == "posix":
        umask = os.umask(0)
        os.umask(umask)
        os.chmod(tmp, 0o777 & ~umask)
    if dst.exists():
        os.rmdir(dst)
    os.rename(tmp, dst)


def scan_directory(src: Path) -> Tuple[List[Tuple[str, Path]], List[str], List[str]]:
    """Return ``(files, dirs, skipped)``; paths are relative POSIX strings. No symlinks followed."""
    files: List[Tuple[str, Path]] = []
    dirs: List[str] = []
    skipped: List[str] = []
    for root, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames.sort()
        filenames.sort()
        rel_root = Path(root).relative_to(src)
        for d in list(dirnames):
            full = Path(root) / d
            rel = (rel_root / d).as_posix()
            if full.is_symlink():
                skipped.append(rel)
                dirnames.remove(d)
            else:
                dirs.append(rel)
        for f in filenames:
            full = Path(root) / f
            rel = (rel_root / f).as_posix()
            if full.is_symlink() or not full.is_file():
                skipped.append(rel)
            else:
                files.append((rel, full))
    return files, dirs, skipped


def _write_directory(
    entries: List[Tuple[str, Opener]],
    dirs: List[str],
    dst: Path,
    password: str,
    *,
    hide_names: bool,
    kdf: KdfParams,
    chunk_log2: int,
) -> Dict[str, str]:
    """Write a v3 directory; return ``{relative path: sha256 of the plaintext}``."""
    _prepare_destination(dst)
    tmp = Path(tempfile.mkdtemp(prefix=".plk-dir-", dir=str(dst.parent)))
    try:
        dir_header = Header(
            KDF_ARGON2ID, 0, MANIFEST_CHUNK_LOG2, os.urandom(SALT_SIZE),
            os.urandom(NONCE_PREFIX_SIZE), kdf,
        )
        dirkey = derive_key(dir_header, password)

        used = set()
        hashes: Dict[str, str] = {}
        manifest_files = []
        for rel, opener in entries:
            check_rel(rel)
            if hide_names:
                stored = secrets.token_hex(8) + SUFFIX
                while stored in used:
                    stored = secrets.token_hex(8) + SUFFIX
            else:
                stored = rel + SUFFIX
            used.add(stored)
            target = tmp / stored
            target.parent.mkdir(parents=True, exist_ok=True)

            header = Header(
                KDF_DIRKEY, 0, chunk_log2, os.urandom(SALT_SIZE), os.urandom(NONCE_PREFIX_SIZE)
            )
            key = hkdf_file_key(dirkey, header.salt)
            fin, size = opener()
            reader = _HashReader(fin)
            try:
                with open(target, "wb") as out:
                    out.write(header.encode())
                    written = encrypt_stream(reader, out, header, key)  # type: ignore[arg-type]
                    out.flush()
                    os.fsync(out.fileno())
            finally:
                fin.close()
            hashes[rel] = reader.sha.hexdigest()
            if written != size:
                raise PowerlockError(f"{rel}: the input changed while it was being encrypted")
            manifest_files.append({"path": rel, "stored": stored, "size": size})

        manifest = json.dumps(
            {"version": 1, "files": manifest_files, "dirs": dirs},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        with open(tmp / MANIFEST_NAME, "wb") as out:
            out.write(dir_header.encode())
            encrypt_stream(io.BytesIO(manifest), out, dir_header, dirkey)
            out.flush()
            os.fsync(out.fileno())
        _publish_tree(tmp, dst)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return hashes


def encrypt_directory(
    src: PathLike,
    dst: PathLike,
    password: str,
    *,
    hide_names: bool = False,
    kdf: KdfParams = KdfParams(),
    chunk_log2: int = DEFAULT_CHUNK_LOG2,
) -> DirResult:
    """Encrypt a directory tree into ``dst`` (must not exist or be empty).

    The operation is all-or-nothing: on any error ``dst`` is not created.
    Symlinks and special files are skipped and reported in the result.
    """
    src_path, dst_path = Path(src), Path(dst)
    if not src_path.is_dir():
        raise NotADirectoryError(str(src_path))
    if _inside(dst_path, src_path):
        raise PowerlockError("The destination must not be inside the source directory")
    files, dirs, skipped = scan_directory(src_path)

    def make_opener(path: Path) -> Opener:
        return lambda: (open(path, "rb"), os.path.getsize(path))

    entries = [(rel, make_opener(full)) for rel, full in files]
    _write_directory(entries, dirs, dst_path, password, hide_names=hide_names,
                     kdf=kdf, chunk_log2=chunk_log2)
    return DirResult(files=len(entries), skipped=skipped)


def _load_manifest(src: Path, password: str) -> Tuple[bytes, dict]:
    path = src / MANIFEST_NAME
    if path.is_symlink() or not path.is_file():
        raise FormatError("Not a Powerlock directory (manifest missing)")
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise FormatError("Manifest too large")
    with open(path, "rb") as fin:
        header = read_header(fin)
        if header.kdf_id != KDF_ARGON2ID or header.has_metadata:
            raise FormatError("Bad manifest header")
        dirkey = derive_key(header, password)
        sink = io.BytesIO()
        decrypt_stream(fin, sink, header, dirkey)
    try:
        data = json.loads(sink.getvalue().decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise FormatError("Manifest is not valid") from None
    if not isinstance(data, dict) or data.get("version") != 1:
        raise FormatError("Unsupported manifest version")
    return dirkey, data


def _parse_manifest(data: dict) -> Tuple[List[dict], List[str]]:
    files, dirs = data.get("files"), data.get("dirs", [])
    if not isinstance(files, list) or not isinstance(dirs, list):
        raise FormatError("Manifest is not valid")
    seen_paths, seen_stored = set(), set()
    parsed = []
    for item in files:
        if not isinstance(item, dict):
            raise FormatError("Manifest is not valid")
        path, stored, size = item.get("path"), item.get("stored"), item.get("size")
        if not isinstance(path, str) or not isinstance(stored, str):
            raise FormatError("Manifest is not valid")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise FormatError("Manifest is not valid")
        check_rel(path)
        check_rel(stored)
        if path in seen_paths or stored in seen_stored or stored == MANIFEST_NAME:
            raise FormatError("Manifest has duplicate entries")
        seen_paths.add(path)
        seen_stored.add(stored)
        parsed.append({"path": path, "stored": stored, "size": size})
    clean_dirs = []
    for d in dirs:
        if not isinstance(d, str):
            raise FormatError("Manifest is not valid")
        clean_dirs.append(check_rel(d))
    return parsed, clean_dirs


def decrypt_directory(src: PathLike, dst: PathLike, password: str) -> DirResult:
    """Decrypt a directory made by :func:`encrypt_directory` into ``dst`` (all-or-nothing)."""
    src_path, dst_path = Path(src), Path(dst)
    if not src_path.is_dir():
        raise NotADirectoryError(str(src_path))
    if _inside(dst_path, src_path):
        raise PowerlockError("The destination must not be inside the source directory")
    dirkey, data = _load_manifest(src_path, password)
    entries, dirs = _parse_manifest(data)

    _prepare_destination(dst_path)
    tmp = Path(tempfile.mkdtemp(prefix=".plk-dir-", dir=str(dst_path.parent)))
    try:
        try:
            for d in dirs:
                (tmp / d).mkdir(parents=True, exist_ok=True)
            for item in entries:
                source = src_path / item["stored"]
                if source.is_symlink() or not source.is_file():
                    raise FormatError(f"Missing file: {item['stored']}")
                target = tmp / item["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                with open(source, "rb") as fin:
                    header = read_header(fin)
                    if header.kdf_id != KDF_DIRKEY or header.has_metadata:
                        raise FormatError(f"Bad file header: {item['stored']}")
                    key = hkdf_file_key(dirkey, header.salt)
                    with open(target, "xb") as out:
                        _, written = decrypt_stream(fin, out, header, key)
                if written != item["size"]:
                    raise FormatError(f"Size mismatch: {item['path']}")
        except (FileExistsError, NotADirectoryError):
            raise FormatError("Manifest paths conflict with each other") from None

        known = {item["stored"] for item in entries} | {MANIFEST_NAME}
        extra = []
        for root, _, names in os.walk(src_path):
            for n in names:
                rel = (Path(root) / n).relative_to(src_path).as_posix()
                if rel not in known:
                    extra.append(rel)
        _publish_tree(tmp, dst_path)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return DirResult(files=len(entries), extra=sorted(extra))


# ---------------------------------------------------------------- Powerlock 2.x directories


def _legacy_entries(
    src: Path, password: str, legacy_names: bool
) -> Tuple[List[Tuple[str, Opener]], List[str], List[str]]:
    """Plaintext entries of a 2.x directory (mirrored tree of ``*.enc`` files)."""
    files, dirs, skipped = scan_directory(src)
    entries: List[Tuple[str, Opener]] = []
    for rel, full in files:
        parent, _, base = rel.rpartition("/")
        if legacy_names:
            data = full.read_bytes()
            base = legacy_v2.decrypt_v2_name(full.name, data, password)
        if not base.endswith(".enc") or len(base) <= 4:
            skipped.append(rel)
            continue
        out_rel = (parent + "/" if parent else "") + base[:-4]

        def opener(path: Path = full) -> Tuple[BinaryIO, int]:
            plain = legacy_v2.decrypt_v2(path.read_bytes(), password)
            return io.BytesIO(plain), len(plain)

        entries.append((out_rel, opener))
    return entries, dirs, skipped


def decrypt_legacy_directory(
    src: PathLike, dst: PathLike, password: str, *, legacy_names: bool = False
) -> DirResult:
    """Decrypt a directory written by Powerlock 2.x into ``dst`` (all-or-nothing)."""
    src_path, dst_path = Path(src), Path(dst)
    if not src_path.is_dir():
        raise NotADirectoryError(str(src_path))
    if _inside(dst_path, src_path):
        raise PowerlockError("The destination must not be inside the source directory")
    entries, dirs, skipped = _legacy_entries(src_path, password, legacy_names)
    _prepare_destination(dst_path)
    tmp = Path(tempfile.mkdtemp(prefix=".plk-dir-", dir=str(dst_path.parent)))
    try:
        for rel in dirs:
            (tmp / rel).mkdir(parents=True, exist_ok=True)
        for rel, opener in entries:
            check_rel(rel)
            target = tmp / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            fin, _ = opener()
            with fin, open(target, "xb") as out:
                shutil.copyfileobj(fin, out)
        _publish_tree(tmp, dst_path)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return DirResult(files=len(entries), skipped=skipped)


def migrate_directory(
    src: PathLike,
    dst: PathLike,
    password: str,
    *,
    legacy_names: bool = False,
    hide_names: bool = False,
    kdf: KdfParams = KdfParams(),
    chunk_log2: int = DEFAULT_CHUNK_LOG2,
) -> DirResult:
    """Convert a 2.x directory into a v3 directory (originals are never touched)."""
    src_path, dst_path = Path(src), Path(dst)
    if not src_path.is_dir():
        raise NotADirectoryError(str(src_path))
    if _inside(dst_path, src_path):
        raise PowerlockError("The destination must not be inside the source directory")
    entries, dirs, skipped = _legacy_entries(src_path, password, legacy_names)
    hashes = _write_directory(entries, dirs, dst_path, password, hide_names=hide_names,
                              kdf=kdf, chunk_log2=chunk_log2)
    try:
        verify_directory(dst_path, password, hashes)  # authenticates and compares every file
    except BaseException:
        shutil.rmtree(dst_path, ignore_errors=True)
        raise
    return DirResult(files=len(entries), skipped=skipped)


def verify_directory(src: PathLike, password: str, expected: Dict[str, str]) -> None:
    """Decrypt every file of a v3 directory into a hash (nothing is written) and compare.

    ``expected`` maps relative paths to the SHA-256 of their plaintext.
    """
    src_path = Path(src)
    dirkey, data = _load_manifest(src_path, password)
    entries, _ = _parse_manifest(data)
    if {e["path"] for e in entries} != set(expected):
        raise PowerlockError("Verification failed: file list differs")
    for item in entries:
        with open(src_path / item["stored"], "rb") as fin:
            header = read_header(fin)
            if header.kdf_id != KDF_DIRKEY:
                raise FormatError("Bad file header")
            sink = _HashSink()
            decrypt_stream(fin, sink, header, hkdf_file_key(dirkey, header.salt))  # type: ignore
        if sink.hexdigest() != expected[item["path"]]:
            raise PowerlockError(f"Verification failed: {item['path']}")
