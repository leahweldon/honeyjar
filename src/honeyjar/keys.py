"""Per-machine key for fingerprints.

Fingerprints are HMAC-SHA256 with a random key kept at ``<home>/.honeyjar/key``.
They are stable on one machine, so the same secret can be matched across
files and snapshots, but a shared report or snapshot cannot be used to test
guesses of short or low-entropy secrets without that key.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import stat
from pathlib import Path

from honeyjar.files import ensure_private_dir, write_private

KEY_PATH = Path(".honeyjar/key")
KEY_BYTES = 32
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_KEY_TEXT = re.compile(r"^[0-9a-f]{64}$")


class FingerprintKeyError(Exception):
    pass


def key_path(home: Path) -> Path:
    return home / KEY_PATH


def load_or_create_key(home: Path) -> tuple[bytes, bool]:
    """The fingerprint key for ``home``, creating it if needed.

    Returns ``(key, created)``. Refuses a symlinked ``.honeyjar`` folder or key
    file, and never replaces an existing key: changing it would make every
    fingerprint change.
    """
    path = key_path(home)
    try:
        ensure_private_dir(path.parent, home)
    except OSError as exc:
        raise FingerprintKeyError(f"cannot use {KEY_PATH.parent}: {exc}") from None
    created = False
    try:
        write_private(path, secrets.token_hex(KEY_BYTES) + "\n", exclusive=True)
        created = True
    except FileExistsError:
        pass
    except OSError as exc:
        raise FingerprintKeyError(f"cannot create {KEY_PATH} ({type(exc).__name__})") from None
    return _read(path), created


def _read(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
    except OSError as exc:
        raise FingerprintKeyError(
            f"cannot read {KEY_PATH}; it must be a regular file, not a symlink "
            f"({type(exc).__name__})"
        ) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FingerprintKeyError(f"{KEY_PATH} is not a regular file")
        if info.st_mode & 0o077 and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        text = os.read(fd, 1024).decode("ascii", errors="replace").strip()
    finally:
        os.close(fd)
    if not _KEY_TEXT.match(text):
        # The content is never echoed: it is key material.
        raise FingerprintKeyError(
            f"{KEY_PATH} is malformed; delete it to create a new key "
            "(fingerprints from earlier scans and snapshots will no longer match)"
        )
    return bytes.fromhex(text)


def key_id(key: bytes) -> str:
    """A short public identifier for the key, used to tell snapshots apart."""
    return hmac.new(key, b"honeyjar-key-id", hashlib.sha256).hexdigest()[:12]
