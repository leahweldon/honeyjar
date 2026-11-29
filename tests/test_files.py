from __future__ import annotations

import os
from pathlib import Path

import pytest

from honeyjar.files import UnsafePathError, atomic_write, fsync_dir

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


@posix_only
def test_atomic_write_keeps_mode_and_owner(tmp_path: Path) -> None:
    target = tmp_path / "config"
    target.write_text("old")
    target.chmod(0o640)
    before = target.stat()
    atomic_write(target, b"new")
    after = target.stat()
    assert target.read_bytes() == b"new"
    assert (after.st_mode & 0o777, after.st_uid, after.st_gid) == (
        0o640,
        before.st_uid,
        before.st_gid,
    )
    assert [p.name for p in tmp_path.iterdir()] == ["config"]


@posix_only
def test_atomic_write_with_new_mode(tmp_path: Path) -> None:
    target = tmp_path / "config"
    target.write_text("old")
    target.chmod(0o644)
    atomic_write(target, b"new", mode=0o600)
    assert target.stat().st_mode & 0o777 == 0o600


def test_interrupted_write_leaves_original(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "config"
    target.write_bytes(b"original content\n")

    def crash(*_args: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(KeyboardInterrupt):
        atomic_write(target, b"half-written")
    assert target.read_bytes() == b"original content\n"
    assert [p.name for p in tmp_path.iterdir()] == ["config"]


def test_crash_during_fsync_leaves_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "config"
    target.write_bytes(b"original\n")

    def fail(_fd: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(OSError, match="disk full"):
        atomic_write(target, b"new")
    assert target.read_bytes() == b"original\n"
    assert [p.name for p in tmp_path.iterdir()] == ["config"]


@posix_only
def test_atomic_write_refuses_symlink_and_dirs(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.write_text("keep")
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(UnsafePathError, match="symlink"):
        atomic_write(link, b"x")
    assert real.read_text() == "keep"
    assert link.is_symlink()
    with pytest.raises(UnsafePathError, match="not a regular file"):
        atomic_write(tmp_path, b"x")


def test_atomic_write_refuses_other_owner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "config"
    target.write_text("x")
    monkeypatch.setattr(os, "getuid", lambda: target.stat().st_uid + 1)
    with pytest.raises(UnsafePathError, match="another user"):
        atomic_write(target, b"y")


def test_fsync_dir_tolerates_missing(tmp_path: Path) -> None:
    fsync_dir(tmp_path / "missing")
    fsync_dir(tmp_path)
