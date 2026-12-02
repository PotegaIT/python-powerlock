"""Command line interface: ``powerlock encrypt|decrypt|migrate|info``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, dirs, files, legacy_v2
from .errors import AuthenticationError, FormatError, PowerlockError
from .format import KdfParams, read_header
from .passwords import PasswordError, password_problems, read_password

EXIT_OK = 0
EXIT_ERROR = 1  # I/O problem, existing output, internal failure
EXIT_AUTH = 2  # wrong password, corrupted or invalid file
EXIT_USAGE = 3  # bad command line
EXIT_INTERRUPTED = 130

# Powerlock 2.x flags still work: -e, -d, -et, -dt.
_LEGACY_FLAGS = {
    "-e": ["encrypt"],
    "--encrypt": ["encrypt"],
    "-d": ["decrypt"],
    "--decrypt": ["decrypt"],
    "-et": ["encrypt", "--hide-names"],
    "--encrypt-title": ["encrypt", "--hide-names"],
    "-dt": ["decrypt", "--legacy-names"],
    "--decrypt-title": ["decrypt", "--legacy-names"],
}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # usage errors use their own exit code
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="powerlock", description="Encrypt and decrypt files and directories.")
    p.add_argument("--version", action="version", version=f"powerlock {__version__}")
    sub = p.add_subparsers(dest="command", parser_class=_Parser, metavar="COMMAND")
    sub.required = True

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
        sp.add_argument("--password-file", metavar="FILE", help="read the password from a file")
        sp.add_argument("-q", "--quiet", action="store_true", help="print only errors")

    enc = sub.add_parser("encrypt", help="encrypt a file or directory")
    enc.add_argument("source")
    enc.add_argument("destination")
    enc.add_argument("--hide-names", action="store_true", help="hide original file names")
    enc.add_argument("-f", "--force", action="store_true", help="overwrite an existing file")
    enc.add_argument("--allow-weak", action="store_true", help="accept a weak password")
    common(enc)

    dec = sub.add_parser("decrypt", help="decrypt a file or directory")
    dec.add_argument("source")
    dec.add_argument("destination")
    dec.add_argument("-f", "--force", action="store_true", help="overwrite an existing file")
    dec.add_argument("--legacy", action="store_true", help="force reading as Powerlock 2.x")
    dec.add_argument("--legacy-names", action="store_true", help="2.x file names were encrypted")
    common(dec)

    mig = sub.add_parser("migrate", help="convert Powerlock 2.x files to the v3 format")
    mig.add_argument("source")
    mig.add_argument("destination")
    mig.add_argument("--legacy-names", action="store_true", help="2.x file names were encrypted")
    mig.add_argument("--hide-names", action="store_true", help="hide names in the new files")
    mig.add_argument("-f", "--force", action="store_true", help="overwrite an existing file")
    common(mig)

    info = sub.add_parser("info", help="show header information of a file (no password needed)")
    info.add_argument("source")
    return p


def _say(args: argparse.Namespace, text: str) -> None:
    if not getattr(args, "quiet", False):
        print(text)


def _warn(text: str) -> None:
    print(f"warning: {text}", file=sys.stderr)


def _password(args: argparse.Namespace, *, confirm: bool) -> str:
    return read_password(
        confirm=confirm,
        password_stdin=args.password_stdin,
        password_file=args.password_file,
    )


def _check_strength(args: argparse.Namespace, password: str, *, enforce: bool) -> None:
    problems = password_problems(password)
    if not problems:
        return
    text = "weak password: " + ", ".join(problems)
    if enforce and not args.allow_weak:
        raise PasswordError(text + " (use --allow-weak to accept it)")
    _warn(text)


def _cmd_encrypt(args: argparse.Namespace, kdf: KdfParams) -> int:
    src, dst = Path(args.source), Path(args.destination)
    if not src.exists():
        raise FileNotFoundError(f"{src} does not exist")
    password = _password(args, confirm=not (args.password_stdin or args.password_file))
    _check_strength(args, password, enforce=True)
    if src.is_dir():
        res = dirs.encrypt_directory(src, dst, password, hide_names=args.hide_names, kdf=kdf)
        for s in res.skipped:
            _warn(f"skipped (symlink or special file): {s}")
        _say(args, f"Encrypted {res.files} file(s) to {dst}")
    else:
        out = files.encrypt_file(
            src, dst, password, hide_name=args.hide_names, overwrite=args.force, kdf=kdf
        )
        _say(args, f"Encrypted file: {out}")
    return EXIT_OK


def _cmd_decrypt(args: argparse.Namespace, kdf: KdfParams) -> int:
    src, dst = Path(args.source), Path(args.destination)
    if not src.exists():
        raise FileNotFoundError(f"{src} does not exist")
    password = _password(args, confirm=False)
    if src.is_dir():
        if (src / dirs.MANIFEST_NAME).exists() and not args.legacy:
            res = dirs.decrypt_directory(src, dst, password)
        else:
            res = dirs.decrypt_legacy_directory(
                src, dst, password, legacy_names=args.legacy_names
            )
        for s in res.skipped:
            _warn(f"skipped (not a Powerlock 2.x file): {s}")
        for e in res.extra:
            _warn(f"not listed in the manifest, ignored: {e}")
        _say(args, f"Decrypted {res.files} file(s) to {dst}")
    else:
        out = files.decrypt_file(
            src, dst, password, overwrite=args.force, legacy=args.legacy,
            legacy_encrypted_name=args.legacy_names,
        )
        _say(args, f"Decrypted file: {out}")
    return EXIT_OK


def _cmd_migrate(args: argparse.Namespace, kdf: KdfParams) -> int:
    src, dst = Path(args.source), Path(args.destination)
    if not src.exists():
        raise FileNotFoundError(f"{src} does not exist")
    password = _password(args, confirm=False)
    _check_strength(args, password, enforce=False)
    if src.is_dir():
        res = dirs.migrate_directory(
            src, dst, password, legacy_names=args.legacy_names,
            hide_names=args.hide_names, kdf=kdf,
        )
        for s in res.skipped:
            _warn(f"skipped (not a Powerlock 2.x file): {s}")
        _say(args, f"Migrated {res.files} file(s) to {dst}; originals were not changed")
    else:
        out = files.migrate_file(
            src, dst, password, legacy_encrypted_name=args.legacy_names,
            hide_name=args.hide_names, overwrite=args.force, kdf=kdf,
        )
        _say(args, f"Migrated file: {out}; the original was not changed")
    return EXIT_OK


def _cmd_info(args: argparse.Namespace, kdf: KdfParams) -> int:
    src = Path(args.source)
    if src.is_dir():
        marker = src / dirs.MANIFEST_NAME
        kind = "Powerlock v3 directory" if marker.exists() else "directory (not a v3 directory)"
        print(f"{src}: {kind}")
        return EXIT_OK
    if not src.is_file():
        raise FileNotFoundError(f"{src} does not exist")
    if not files.is_v3_file(src):
        print(f"{src}: no Powerlock v3 header (Powerlock 2.x file or not a Powerlock file)")
        return EXIT_OK
    with open(src, "rb") as f:
        h = read_header(f)
    print(f"{src}: Powerlock v3 file")
    print(f"  key derivation : {'Argon2id' if h.kdf is not None else 'directory key (HKDF)'}")
    if h.kdf is not None:
        weak = "  (weak parameters)" if h.kdf.is_weak else ""
        print(f"  argon2         : {h.kdf.m_kib // 1024} MiB, t={h.kdf.t}, p={h.kdf.p}{weak}")
    print(f"  chunk size     : {h.chunk_size // 1024} KiB")
    print(f"  stored name    : {'yes' if h.has_metadata else 'no'}")
    return EXIT_OK


_COMMANDS = {
    "encrypt": _cmd_encrypt,
    "decrypt": _cmd_decrypt,
    "migrate": _cmd_migrate,
    "info": _cmd_info,
}


def _translate_legacy(argv: List[str]) -> List[str]:
    if argv and argv[0] in _LEGACY_FLAGS:
        return _LEGACY_FLAGS[argv[0]] + argv[1:]
    return argv


def main(argv: Optional[List[str]] = None, *, kdf: KdfParams = KdfParams()) -> int:
    """Run the CLI; return the process exit code."""
    raw = list(sys.argv[1:] if argv is None else argv)
    args = _build_parser().parse_args(_translate_legacy(raw))
    try:
        return _COMMANDS[args.command](args, kdf)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED
    except (AuthenticationError, FormatError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_AUTH
    except PasswordError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileExistsError as exc:
        print(f"error: already exists: {exc} (use --force for files)", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, PowerlockError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
