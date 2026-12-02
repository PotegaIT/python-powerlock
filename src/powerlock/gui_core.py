"""GUI logic without any tkinter code, so it can be tested and reused."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import dirs, files
from .format import KdfParams
from .passwords import password_problems

ENCRYPT = "encrypt"
DECRYPT = "decrypt"


@dataclass
class Job:
    operation: str  # ENCRYPT or DECRYPT
    source: str
    output_dir: str  # folder in which the result is created
    password: str
    confirm: str = ""
    hide_names: bool = False  # encrypt: hide names; decrypt: 2.x names were encrypted
    allow_weak: bool = False
    overwrite: bool = False


def validate(job: Job) -> Optional[str]:
    """Return a user-facing error message, or None when the job can start."""
    if not job.source or not job.output_dir or not job.password:
        return "All fields are required."
    src, out = Path(job.source), Path(job.output_dir)
    if not src.exists():
        return "The input path does not exist."
    if not out.is_dir():
        return "The output folder does not exist."
    if job.operation == ENCRYPT:
        if job.password != job.confirm:
            return "Passwords do not match."
        problems = password_problems(job.password)
        if problems and not job.allow_weak:
            return "Password is too weak: " + ", ".join(problems) + "."
    return None


def _dir_target(job: Job, src: Path) -> Path:
    if job.operation == ENCRYPT:
        return Path(job.output_dir) / (src.name + ".plk")
    name = src.name[:-4] if src.name.endswith(".plk") and len(src.name) > 4 else src.name + "_decrypted"
    return Path(job.output_dir) / name


def run(job: Job, kdf: KdfParams = KdfParams()) -> str:
    """Execute the job (blocking) and return a success message. Raises on failure."""
    problem = validate(job)
    if problem:
        raise ValueError(problem)
    src, out = Path(job.source), Path(job.output_dir)

    if src.is_dir():
        target = _dir_target(job, src)
        if job.operation == ENCRYPT:
            res = dirs.encrypt_directory(src, target, job.password, hide_names=job.hide_names, kdf=kdf)
        elif (src / dirs.MANIFEST_NAME).exists():
            res = dirs.decrypt_directory(src, target, job.password)
        else:
            res = dirs.decrypt_legacy_directory(src, target, job.password, legacy_names=job.hide_names)
        note = f" Skipped {len(res.skipped)} item(s)." if res.skipped else ""
        return f"{res.files} file(s) written to {target}.{note}"

    if job.operation == ENCRYPT:
        target = out / (src.name + ".plk")
        written = files.encrypt_file(
            src, target, job.password, hide_name=job.hide_names, overwrite=job.overwrite, kdf=kdf
        )
    else:
        written = files.decrypt_file(
            src, out, job.password, overwrite=job.overwrite, legacy_encrypted_name=job.hide_names
        )
    return f"Saved as {written}."
