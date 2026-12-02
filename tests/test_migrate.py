import hashlib
import json
from pathlib import Path

import pytest

from powerlock import AuthenticationError, FormatError, PowerlockError, decrypt_file, is_v3_file
from powerlock.dirs import (
    decrypt_directory,
    decrypt_legacy_directory,
    migrate_directory,
)
from powerlock.files import migrate_file

FIX = Path(__file__).parent / "fixtures"
V2 = json.loads((FIX / "v2" / "manifest.json").read_text(encoding="utf-8"))
DIRS = json.loads((FIX / "v2dir_manifest.json").read_text(encoding="utf-8"))


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tree_hashes(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): sha(p) for p in root.rglob("*") if p.is_file()}


@pytest.mark.parametrize("name", ["empty.enc", "one_byte.enc", "text_4097.enc"])
def test_migrate_file_roundtrip(name, tmp_path, fast_kdf):
    info = V2[name]
    out = migrate_file(FIX / "v2" / name, tmp_path / "new.plk", info["password"], kdf=fast_kdf)
    assert is_v3_file(out)
    plain = decrypt_file(out, tmp_path / "plain", info["password"])
    assert sha(plain) == info["sha256"]


def test_migrate_leaves_original_untouched(tmp_path, fast_kdf):
    src = tmp_path / "old.enc"
    src.write_bytes((FIX / "v2" / "text_4097.enc").read_bytes())
    before = src.read_bytes()
    migrate_file(src, tmp_path / "new.plk", V2["text_4097.enc"]["password"], kdf=fast_kdf)
    assert src.read_bytes() == before


def test_migrate_wrong_password_writes_nothing(tmp_path, fast_kdf):
    with pytest.raises(AuthenticationError):
        migrate_file(FIX / "v2" / "text_4097.enc", tmp_path / "n.plk", "Wrong-Pass-999!", kdf=fast_kdf)
    assert list(tmp_path.iterdir()) == []


def test_migrate_encrypted_name_into_directory(tmp_path, fast_kdf):
    key = next(k for k in V2 if k.startswith("named/"))
    info = V2[key]
    out_dir = tmp_path / "o"
    out_dir.mkdir()
    out = migrate_file(
        FIX / "v2" / key, out_dir, info["password"], legacy_encrypted_name=True, kdf=fast_kdf
    )
    assert out.name == info["original_name"][: -4] + ".plk"  # ".enc" of the old name dropped? see below


@pytest.mark.parametrize("sub", ["v2dir", "v2dir_et"])
def test_decrypt_legacy_directory(sub, tmp_path):
    out = tmp_path / "out"
    res = decrypt_legacy_directory(
        FIX / sub, out, DIRS["password"], legacy_names=(sub == "v2dir_et")
    )
    assert res.files == 3 and res.skipped == []
    assert tree_hashes(out) == DIRS["files"]


@pytest.mark.parametrize("sub", ["v2dir", "v2dir_et"])
@pytest.mark.parametrize("hide", [False, True])
def test_migrate_directory_end_to_end(sub, hide, tmp_path, fast_kdf):
    enc = tmp_path / "v3"
    res = migrate_directory(
        FIX / sub, enc, DIRS["password"], legacy_names=(sub == "v2dir_et"),
        hide_names=hide, kdf=fast_kdf,
    )
    assert res.files == 3
    out = tmp_path / "plain"
    decrypt_directory(enc, out, DIRS["password"])
    assert tree_hashes(out) == DIRS["files"]


def test_migrate_directory_wrong_password_leaves_nothing(tmp_path, fast_kdf):
    with pytest.raises(AuthenticationError):
        migrate_directory(FIX / "v2dir", tmp_path / "v3", "Wrong-Pass-999!", kdf=fast_kdf)
    assert list(tmp_path.iterdir()) == []


def test_legacy_directory_with_foreign_files_reports_skipped(tmp_path):
    import shutil

    src = tmp_path / "src"
    shutil.copytree(FIX / "v2dir", src)
    (src / "notes.txt").write_text("not encrypted")
    res = decrypt_legacy_directory(src, tmp_path / "out", DIRS["password"])
    assert res.skipped == ["notes.txt"] and res.files == 3
