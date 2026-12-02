import json
import os
from pathlib import Path

import pytest

from powerlock import AuthenticationError, FormatError, PowerlockError
from powerlock.dirs import (
    MANIFEST_NAME,
    check_rel,
    decrypt_directory,
    encrypt_directory,
)
from powerlock.stream import encrypt_stream

CHUNK = dict(chunk_log2=16)


def make_tree(root: Path) -> dict:
    (root / "sub" / "deep").mkdir(parents=True)
    (root / "empty").mkdir()
    data = {
        "a.txt": b"alpha",
        "sub/b.bin": os.urandom(150_000),
        "sub/deep/c": b"",
        "zażółć.txt": "gęślą".encode(),
    }
    for rel, content in data.items():
        (root / rel).write_bytes(content)
    return data


def tree_state(root: Path):
    files = {
        p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()
    }
    dirs = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_dir())
    return files, dirs


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    return src, make_tree(src)


@pytest.mark.parametrize("hide", [False, True])
def test_roundtrip_including_empty_dirs(tree, tmp_path, password, fast_kdf, hide):
    src, data = tree
    enc = tmp_path / "enc"
    res = encrypt_directory(src, enc, password, hide_names=hide, kdf=fast_kdf, **CHUNK)
    assert res.files == len(data) and res.skipped == []
    out = tmp_path / "out"
    dres = decrypt_directory(enc, out, password)
    assert dres.files == len(data) and dres.extra == []
    assert tree_state(out) == tree_state(src)
    assert "empty" in tree_state(out)[1]


def test_hidden_names_leak_nothing(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, hide_names=True, kdf=fast_kdf)
    names = [p.name for p in enc.rglob("*")]
    assert all(n == MANIFEST_NAME or (n.endswith(".plk") and len(n) == 20) for n in names)
    assert not any(p.is_dir() for p in enc.rglob("*"))  # flat layout
    blob = b"".join(p.read_bytes() for p in enc.iterdir())
    assert b"alpha" not in blob and "zażółć".encode() not in blob


def test_plain_layout_mirrors_tree(tree, tmp_path, password, fast_kdf):
    src, data = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    assert (enc / "sub" / "b.bin.plk").is_file() and (enc / MANIFEST_NAME).is_file()


def test_each_file_has_own_salt_and_key_derivation_is_cheap(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    salts = {p.read_bytes()[8:24] for p in enc.rglob("*.plk")}
    assert len(salts) == 4  # kdf_id 2 header: salt at offset 8


def test_wrong_password_creates_nothing(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    before = set(os.listdir(tmp_path))
    with pytest.raises(AuthenticationError):
        decrypt_directory(enc, tmp_path / "out", "wrong-password-1")
    assert set(os.listdir(tmp_path)) == before


def test_tampered_file_aborts_without_output(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf, **CHUNK)
    target = enc / "sub" / "b.bin.plk"
    blob = bytearray(target.read_bytes())
    blob[-3] ^= 1
    target.write_bytes(bytes(blob))
    before = set(os.listdir(tmp_path))
    with pytest.raises(AuthenticationError):
        decrypt_directory(enc, tmp_path / "out", password)
    assert set(os.listdir(tmp_path)) == before  # no partial plaintext, no temp dirs


def test_missing_file_detected(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    (enc / "a.txt.plk").unlink()
    with pytest.raises(FormatError):
        decrypt_directory(enc, tmp_path / "out", password)
    assert not (tmp_path / "out").exists()


def test_swapped_files_detected(tree, tmp_path, password, fast_kdf):
    # Each file key comes from its own salt, so swapping two stored files fails.
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    a, c = enc / "a.txt.plk", enc / "zażółć.txt.plk"
    da, dc = a.read_bytes(), c.read_bytes()
    a.write_bytes(dc)
    c.write_bytes(da)
    with pytest.raises(PowerlockError):
        decrypt_directory(enc, tmp_path / "out", password)


def test_extra_files_reported_not_decrypted(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    (enc / "stray.txt").write_text("x")
    res = decrypt_directory(enc, tmp_path / "out", password)
    assert res.extra == ["stray.txt"] and not (tmp_path / "out" / "stray.txt").exists()


def test_destination_rules(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    taken = tmp_path / "taken"
    taken.mkdir()
    (taken / "x").write_text("x")
    with pytest.raises(FileExistsError):
        encrypt_directory(src, taken, password, kdf=fast_kdf)
    empty = tmp_path / "empty_dest"
    empty.mkdir()
    encrypt_directory(src, empty, password, kdf=fast_kdf)  # empty directory is accepted
    assert (empty / MANIFEST_NAME).exists()
    with pytest.raises(PowerlockError):
        encrypt_directory(src, src / "inside", password, kdf=fast_kdf)
    assert not (src / "inside").exists()


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_symlinks_are_skipped_not_followed(tree, tmp_path, password, fast_kdf):
    src, _ = tree
    secret = tmp_path / "outside.txt"
    secret.write_text("do not leak")
    (src / "link.txt").symlink_to(secret)
    (src / "linkdir").symlink_to(tmp_path)
    enc = tmp_path / "enc"
    res = encrypt_directory(src, enc, password, kdf=fast_kdf)
    assert sorted(res.skipped) == ["link.txt", "linkdir"]
    assert b"do not leak" not in b"".join(p.read_bytes() for p in enc.rglob("*") if p.is_file())


def _forge_manifest(enc: Path, password, fast_kdf, manifest: dict):
    """Write a correctly authenticated manifest with hostile content."""
    import io

    from powerlock.kdf import derive_key

    old = (enc / MANIFEST_NAME).read_bytes()
    from powerlock.format import Header as H

    header = H.decode(old[:43])
    key = derive_key(header, password)
    out = io.BytesIO()
    out.write(header.encode())
    encrypt_stream(io.BytesIO(json.dumps(manifest).encode()), out, header, key)
    (enc / MANIFEST_NAME).write_bytes(out.getvalue())


@pytest.mark.parametrize(
    "evil",
    ["../escape", "/abs", "a/../../b", "a//b", ".", "", "c:/x", "a\\b", "x\x00y"],
)
def test_hostile_manifest_paths_rejected(tree, tmp_path, password, fast_kdf, evil):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    manifest = {"version": 1, "files": [{"path": evil, "stored": "a.txt.plk", "size": 5}], "dirs": []}
    _forge_manifest(enc, password, fast_kdf, manifest)
    with pytest.raises(FormatError):
        decrypt_directory(enc, tmp_path / "out", password)
    assert not (tmp_path / "out").exists()
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize(
    "manifest",
    [
        {"version": 2, "files": []},
        {"version": 1, "files": "x"},
        {"version": 1, "files": [{"path": "a", "stored": "s", "size": -1}]},
        {"version": 1, "files": [{"path": "a", "stored": "s", "size": True}]},
        {"version": 1, "files": [{"path": "a", "stored": "s", "size": 1},
                                 {"path": "a", "stored": "t", "size": 1}]},
        {"version": 1, "files": [{"path": "a", "stored": MANIFEST_NAME, "size": 1}]},
        {"version": 1, "files": [{"path": "a", "stored": "a.txt.plk", "size": 5},
                                 {"path": "a/b", "stored": "sub/b.bin.plk", "size": 5}]},
    ],
)
def test_invalid_manifests_rejected(tree, tmp_path, password, fast_kdf, manifest):
    src, _ = tree
    enc = tmp_path / "enc"
    encrypt_directory(src, enc, password, kdf=fast_kdf)
    _forge_manifest(enc, password, fast_kdf, manifest)
    with pytest.raises(FormatError):
        decrypt_directory(enc, tmp_path / "out", password)
    assert not (tmp_path / "out").exists()


def test_not_a_powerlock_directory(tmp_path, password):
    (tmp_path / "d").mkdir()
    with pytest.raises(FormatError):
        decrypt_directory(tmp_path / "d", tmp_path / "o", password)


def test_check_rel_accepts_normal_paths():
    assert check_rel("a/b/c.txt") == "a/b/c.txt"
    assert check_rel("zażółć/gęślą.txt")


def test_inside_does_not_fail_across_drives(monkeypatch, tmp_path):
    # On Windows os.path.commonpath raises ValueError for paths on different drives.
    from powerlock import dirs

    def boom(paths):
        raise ValueError("Paths don't have the same drive")

    monkeypatch.setattr(dirs.os.path, "commonpath", boom)
    assert dirs._inside(tmp_path / "a", tmp_path / "b") is False
