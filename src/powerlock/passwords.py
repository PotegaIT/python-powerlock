"""Password input and strength policy (length-based, no character-class rules)."""

from __future__ import annotations

import getpass
import sys
from pathlib import Path
from typing import List, Optional

MIN_LENGTH = 12


def password_problems(password: str) -> List[str]:
    """Reasons a password is too weak for *new* encryption (empty list = acceptable)."""
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"shorter than {MIN_LENGTH} characters")
    if password and len(set(password)) < 4:
        problems.append("uses fewer than 4 different characters")
    return problems


class PasswordError(Exception):
    """The password could not be obtained (empty, mismatch, unreadable file)."""


def read_password(
    *,
    confirm: bool,
    password_stdin: bool = False,
    password_file: Optional[str] = None,
    prompt: str = "Password: ",
) -> str:
    """Obtain a password from stdin, a file or an interactive prompt."""
    if password_stdin and password_file:
        raise PasswordError("Use either --password-stdin or --password-file, not both")
    if password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    elif password_file:
        try:
            text = Path(password_file).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PasswordError(f"Cannot read password file: {exc}") from None
        password = text.split("\n", 1)[0].rstrip("\r")
    else:
        password = getpass.getpass(prompt)
        if confirm and getpass.getpass("Confirm password: ") != password:
            raise PasswordError("Passwords do not match")
    if not password:
        raise PasswordError("Password must not be empty")
    return password
