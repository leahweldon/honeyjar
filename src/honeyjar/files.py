"""Writing files that only the owner can read."""

from __future__ import annotations

import contextlib
import os
import stat
import tempfile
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


def atomic_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Replace the content of an existing regular file atomically.

    Writes a temporary file in the same folder, fsyncs it, gives it the
    original owner and permissions (or ``mode`` if given), renames it over
    ``path`` and fsyncs the folder. A crash at any point leaves either the old
    or the new content, never a mix. Refuses symlinks and files owned by
    another user, whose ownership could not be kept.
    """
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode):
        raise UnsafePathError(f"{path.name} is a symlink; refusing to replace it")
    if not stat.S_ISREG(info.st_mode):
        raise UnsafePathError(f"{path.name} is not a regular file")
    if hasattr(os, "getuid") and info.st_uid != os.getuid() and os.getuid() != 0:
        raise UnsafePathError(f"{path.name} is owned by another user")
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if hasattr(os, "chown"):
            os.chown(tmp, info.st_uid, info.st_gid)
        tmp.chmod(mode if mode is not None else stat.S_IMODE(info.st_mode))
        tmp.replace(path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise
    fsync_dir(path.parent)


def fsync_dir(directory: Path) -> None:
    """Flush a folder's entries (a rename) to disk where the OS supports it."""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(fd)
    finally:
        os.close(fd)


def atomic_create(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Create ``path`` with ``data``, failing if it already exists.

    The content is written and fsynced in a temporary file first and then
    hard-linked into place, so the new file appears complete or not at all.
    """
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.chmod(mode)
        try:
            os.link(tmp, path)
        except FileExistsError:
            raise
        except OSError:
            # File systems without hard links: exclusive create instead.
            write_private(path, data.decode("utf-8"), exclusive=True)
            path.chmod(mode)
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
    fsync_dir(path.parent)
