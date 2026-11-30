"""Ways to notice that a decoy file was read.

- :class:`InotifySource` (Linux): live IN_OPEN / IN_ACCESS events from the
  kernel. inotify does not say which process read the file, so honeyjar looks
  in ``/proc/*/fd`` for one that still has it open (best effort: a quick
  reader may be gone by then).
- :class:`AtimeSource` (macOS and Linux): compares access times. A decoy is
  *armed* by setting its access time a minute before its modification time.
  APFS (by default) and Linux ``relatime`` update the access time on a read
  only while it is older than the modification time, so the first read after
  arming moves it, and later reads do not. Each check reports at most one
  read per decoy and re-arms it.
- :class:`FakeSource`: queued events, for tests.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import os
import select
import struct
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path

from honeyjar.tripwire.alerts import AccessEvent, ProcessInfo
from honeyjar.tripwire.registry import TRIPWIRE_DIR, Decoy

ARM_OFFSET_NS = 60 * 1_000_000_000

IN_ACCESS = 0x00000001
IN_CLOSE_WRITE = 0x00000008
IN_CLOSE_NOWRITE = 0x00000010
IN_OPEN = 0x00000020
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
WATCH_MASK = (IN_ACCESS | IN_OPEN | IN_CLOSE_WRITE | IN_CLOSE_NOWRITE | IN_DELETE_SELF
              | IN_MOVE_SELF)  # fmt: skip
_EVENT = struct.Struct("iIII")  # wd, mask, cookie, len


def _time_ns(ns: int) -> datetime:
    return datetime.fromtimestamp(ns / 1e9, UTC)


# --- access times -------------------------------------------------------------------


class AtimeSource:
    backend = "atime"

    @staticmethod
    def arm(path: Path) -> int:
        """Set the access time a minute before the modification time. Never opens the file."""
        info = path.stat(follow_symlinks=False)
        armed = info.st_mtime_ns - ARM_OFFSET_NS
        os.utime(path, ns=(armed, info.st_mtime_ns), follow_symlinks=False)
        return armed

    def check(self, decoys: Iterable[Decoy], home: Path) -> list[AccessEvent]:
        """One event per watched decoy read (or deleted) since it was armed; re-arms them."""
        events = []
        for decoy in decoys:
            if not decoy.watched:
                continue
            path = decoy.file(home)
            try:
                info = path.stat(follow_symlinks=False)
            except FileNotFoundError:
                events.append(AccessEvent(decoy.id, "missing", datetime.now(UTC), self.backend))
                continue
            if decoy.armed_atime_ns is not None and info.st_atime_ns != decoy.armed_atime_ns:
                events.append(
                    AccessEvent(decoy.id, "atime", _time_ns(info.st_atime_ns), self.backend)
                )
            if decoy.armed_atime_ns is None or info.st_atime_ns != decoy.armed_atime_ns:
                decoy.armed_atime_ns = self.arm(path)
        return events


def atime_works(home: Path) -> bool:
    """Whether reading a file in honeyjar's folder moves its armed access time."""
    folder = home / TRIPWIRE_DIR
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    probe = folder / ".atime-probe"
    try:
        probe.write_bytes(b"probe\n")
        armed = AtimeSource.arm(probe)
        with probe.open("rb") as handle:
            handle.read()
        return probe.stat().st_atime_ns != armed
    except OSError:
        return False
    finally:
        with contextlib.suppress(OSError):
            probe.unlink()


# --- inotify ----------------------------------------------------------------------------


def find_openers(path: Path, proc: Path = Path("/proc")) -> list[ProcessInfo]:
    """Processes (of this user) that have ``path`` open now, via /proc/<pid>/fd."""
    target = Path(os.path.realpath(path))
    found = []
    try:
        pids = [p for p in proc.iterdir() if p.name.isdigit() and int(p.name) != os.getpid()]
    except OSError:
        return []
    for pid in pids:
        try:
            links = list((pid / "fd").iterdir())
        except OSError:
            continue
        for link in links:
            try:
                if link.readlink() != target:
                    continue
                name = (pid / "comm").read_text(errors="replace").strip()
            except OSError:
                continue
            exe = None
            with contextlib.suppress(OSError):
                exe = str((pid / "exe").readlink())
            found.append(ProcessInfo(int(pid.name), name, exe))
            break
    return found


class InotifySource:
    backend = "inotify"

    def __init__(self) -> None:
        name = ctypes.util.find_library("c") or "libc.so.6"
        self._libc = ctypes.CDLL(name, use_errno=True)
        if not hasattr(self._libc, "inotify_init1"):
            raise OSError("inotify is not available on this system")
        flags = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        self.fd = self._libc.inotify_init1(flags)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self._ids: dict[int, str] = {}
        self._paths: dict[int, Path] = {}
        self._open: dict[int, int] = {}
        self.overflowed = False

    def watch(self, decoys: Mapping[str, Path]) -> list[str]:
        """Watch exactly these decoys (ID to path). Returns problems, one per failed path."""
        problems = []
        for wd, decoy_id in list(self._ids.items()):
            if decoy_id not in decoys:
                self._libc.inotify_rm_watch(self.fd, wd)
                self._forget(wd)
        watching = set(self._ids.values())
        for decoy_id, path in decoys.items():
            if decoy_id in watching:
                continue
            wd = self._libc.inotify_add_watch(self.fd, os.fsencode(path), WATCH_MASK)
            if wd < 0:
                problems.append(f"{decoy_id}: {os.strerror(ctypes.get_errno())}")
                continue
            self._ids[wd], self._paths[wd], self._open[wd] = decoy_id, path, 0
        return problems

    def _forget(self, wd: int) -> None:
        self._ids.pop(wd, None)
        self._paths.pop(wd, None)
        self._open.pop(wd, None)

    def read(self, timeout: float) -> list[AccessEvent]:
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return []
        try:
            data = os.read(self.fd, 64 * 1024)
        except BlockingIOError:
            return []
        return self._parse(data)

    def _parse(self, data: bytes) -> list[AccessEvent]:
        events = []
        offset = 0
        while offset + _EVENT.size <= len(data):
            wd, mask, _cookie, length = _EVENT.unpack_from(data, offset)
            offset += _EVENT.size + length
            if mask & IN_Q_OVERFLOW:
                self.overflowed = True
                continue
            decoy_id = self._ids.get(wd)
            if decoy_id is None:
                continue
            path = self._paths[wd]
            now = datetime.now(UTC)
            if mask & IN_OPEN:
                # One alert per open; reads within that open are the same access.
                self._open[wd] += 1
                opener = next(iter(find_openers(path)), None)
                events.append(AccessEvent(decoy_id, "open", now, self.backend, opener))
            if mask & IN_ACCESS and self._open[wd] == 0:
                # A read through a descriptor opened before the watch began.
                events.append(AccessEvent(decoy_id, "read", now, self.backend))
            if mask & (IN_CLOSE_WRITE | IN_CLOSE_NOWRITE):
                self._open[wd] = max(0, self._open[wd] - 1)
            if mask & IN_DELETE_SELF:
                events.append(AccessEvent(decoy_id, "missing", now, self.backend))
            if mask & IN_MOVE_SELF:
                events.append(AccessEvent(decoy_id, "moved", now, self.backend))
            if mask & IN_IGNORED:
                self._forget(wd)
        return events

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.close(self.fd)


class FakeSource:
    """Events queued by tests."""

    backend = "fake"

    def __init__(self, events: Iterable[AccessEvent] = ()) -> None:
        self.queue = list(events)
        self.watched: dict[str, Path] = {}
        self.overflowed = False

    def watch(self, decoys: Mapping[str, Path]) -> list[str]:
        self.watched = dict(decoys)
        return []

    def read(self, timeout: float) -> list[AccessEvent]:  # noqa: ARG002 - interface
        events, self.queue = self.queue, []
        return events

    def close(self) -> None:
        pass
