"""Writing files that only the owner can read."""

from __future__ import annotations

import os
from pathlib import Path

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class UnsafePathError(OSError):
    """A path component is a symlink or not a directory where one is needed."""


def ensure_private_dir(path: Path, base: Path) -> Path:
    """Create ``path`` (below ``base``) with owner-only permissions.

    Every component below ``base`` must be a real directory, not a symlink,
    so a planted link cannot redirect writes elsewhere.
    """
    current = base
    for part in path.relative_to(base).parts:
        current = current / part
        if current.is_symlink():
            raise UnsafePathError(f"{part} is a symlink; refusing to write through it")
        if not current.exists():
            current.mkdir(mode=0o700)
        elif not current.is_dir():
            raise UnsafePathError(f"{part} exists and is not a directory")
        current.chmod(0o700)
    return path


def write_private(path: Path, text: str, *, exclusive: bool = False) -> None:
    """Write ``text`` to ``path`` with mode 0600, never through a symlink.

    With ``exclusive``, fail with FileExistsError instead of replacing a file.
    """
    flags = os.O_WRONLY | os.O_CREAT | _NOFOLLOW | (os.O_EXCL if exclusive else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as handle:
            handle.write(text)
    finally:
        os.close(fd)
