"""Exceptions raised by Powerlock."""

from __future__ import annotations


class PowerlockError(Exception):
    """Base class for all Powerlock errors."""


class FormatError(PowerlockError):
    """The input is not a valid Powerlock file (bad header, unknown version, bad metadata)."""


class AuthenticationError(PowerlockError):
    """Authentication failed: wrong password or the data was modified or truncated.

    The two cases are deliberately indistinguishable.
    """

    def __init__(self, message: str = "Wrong password or the file is corrupted.") -> None:
        super().__init__(message)
