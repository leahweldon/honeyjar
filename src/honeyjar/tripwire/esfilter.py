"""Root side of macOS live monitoring: keep the eslogger lines that mention a decoy.

Runs as root from launchd under Apple's ``/usr/bin/python3`` (Python 3.9),
from a root-owned copy in ``/Library/Application Support/honeyjar``. Keep it
one file with standard-library imports only; tests check both.

It reads only two things: the FIFO that the eslogger launch daemon writes
to, and the root-owned list of decoy paths. It never opens a decoy or any
other file named in an event, and parses no event: a line is kept when it
contains a decoy path as JSON would spell it. The unprivileged agent parses
the kept lines, matches paths exactly, skips benign readers and alerts.

Kept lines go to ``events.jsonl`` in the output folder, owned by the user
and readable only by them, rotated to ``events.jsonl.1`` at 1 MiB.
``status.json`` there is a heartbeat with counters, never event content: every
30 s, and within a second of a decoy match.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import select
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1
EVENTS = "events.jsonl"
STATUS = "status.json"
MAX_LINE = 1 << 20  # longer lines are dropped; open events are a few KiB
ROTATE_BYTES = 1 << 20
ERR_LOG_BYTES = 256 << 10
HEARTBEAT = 30.0
MATCH_BEAT = 1.0  # after a decoy match, update status.json at most this often
READ_TIMEOUT = 5.0
LAUNCHCTL = "/bin/launchctl"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class UntrustedError(Exception):
    """A file or folder that others could have written."""


def now_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: UP017 - Python 3.9


def check_trusted(path: str, owner: int, *, folder: bool = False) -> os.stat_result:
    """Refuse symlinks, other owners, and anything group- or world-writable."""
    info = os.lstat(path)
    kind_ok = stat.S_ISDIR(info.st_mode) if folder else stat.S_ISREG(info.st_mode)
    if not kind_ok:
        raise UntrustedError(f"{path} is not a {'folder' if folder else 'regular file'}")
    if info.st_uid != owner or info.st_mode & 0o022:
        raise UntrustedError(f"{path} must be owned by uid {owner} and not writable by others")
    return info


def load_paths(path: str, owner: int) -> tuple[list[str], str]:
    """Decoy paths from the root-owned list, and the list's SHA-256.

    The list is ``{"schema_version": 1, "paths": [...]}``.
    """
    check_trusted(path, owner)
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        raw = handle.read(1 << 20)
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{path}: unsupported path list")
    paths = data.get("paths")
    if not isinstance(paths, list):
        raise ValueError(f"{path}: unsupported path list")
    found = [p for p in paths if isinstance(p, str) and p.startswith("/")]
    return found, hashlib.sha256(raw).hexdigest()


def dump_paths(paths: list[str]) -> bytes:
    """The path list as :func:`load_paths` reads it. Written by the user side."""
    data = {"schema_version": SCHEMA_VERSION, "paths": sorted(set(paths))}
    return (json.dumps(data, indent=2) + "\n").encode()


def needles(paths: list[str]) -> list[bytes]:
    """Each path as it can appear inside a JSON string: escaped or not, slashes too."""
    found = set()
    for path in paths:
        for text in (json.dumps(path)[1:-1], json.dumps(path, ensure_ascii=False)[1:-1]):
            found.add(text.encode("utf-8"))
            found.add(text.replace("/", "\\/").encode("utf-8"))
    return sorted(found)


class Output:
    """events.jsonl and status.json in a trusted folder, owned by the user."""

    def __init__(
        self, folder: str, uid: int, gid: int, owner: int, rotate_bytes: int = ROTATE_BYTES
    ) -> None:
        check_trusted(folder, owner, folder=True)
        self.folder, self.uid, self.gid = folder, uid, gid
        self.path = Path(folder) / EVENTS
        self.rotate_bytes = rotate_bytes
        self.fd: int | None = None

    def _own(self, fd: int) -> None:
        os.fchmod(fd, 0o600)
        os.fchown(fd, self.uid, self.gid)

    def _open(self) -> int:
        if self.fd is None:
            self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW, 0o600)
            self._own(self.fd)
        return self.fd

    def write(self, line: bytes) -> None:
        fd = self._open()
        os.write(fd, line.rstrip(b"\r\n") + b"\n")
        if os.fstat(fd).st_size >= self.rotate_bytes:
            os.close(fd)
            self.fd = None
            self.path.replace(self.path.with_name(EVENTS + ".1"))

    def status(self, data: dict[str, object]) -> None:
        target = Path(self.folder) / STATUS
        tmp = target.with_name(STATUS + ".tmp")
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
        try:
            self._own(fd)
            os.write(fd, (json.dumps(data, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)
        tmp.replace(target)

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class Filter:
    """Copies matching lines from a stream to an Output; reloads the path list when it changes."""

    def __init__(
        self, paths_file: str, output: Output, owner: int, err_log: str | None = None
    ) -> None:
        self.paths_file, self.output, self.owner = paths_file, output, owner
        self.err_log = err_log
        self.needles: list[bytes] = []
        self.path_count = 0
        self.paths_sha256: str | None = None
        self.paths_mtime_ns: int | None = None
        self.counts = {"lines": 0, "matched": 0, "dropped": 0}
        self.started = now_text()
        self.problem: str | None = None
        self.fresh = False  # a match since the last heartbeat
        self.reload()

    def reload(self) -> None:
        """Re-read the path list if its modification time changed. Keeps the old list on error."""
        try:
            mtime = os.lstat(self.paths_file).st_mtime_ns
            if mtime == self.paths_mtime_ns:
                return
            paths, self.paths_sha256 = load_paths(self.paths_file, self.owner)
            self.needles, self.path_count = needles(paths), len(paths)
            self.paths_mtime_ns, self.problem = mtime, None
        except (OSError, ValueError, UntrustedError) as exc:
            self.problem = f"path list: {exc}"

    def line(self, line: bytes) -> None:
        self.counts["lines"] += 1
        if any(n in line for n in self.needles):
            self.counts["matched"] += 1
            self.fresh = True
            self.output.write(line)

    def heartbeat(self) -> None:
        if self.err_log:
            cap_log(self.err_log)
        self.fresh = False
        data: dict[str, object] = {
            "schema_version": SCHEMA_VERSION, "pid": os.getpid(), "started": self.started,
            "updated": now_text(), "paths": self.path_count,
            "paths_sha256": self.paths_sha256,
            "paths_mtime_ns": self.paths_mtime_ns, "problem": self.problem,
        }  # fmt: skip
        data.update(self.counts)
        self.output.status(data)

    def run(
        self, fd: int, *, clock: Callable[[], float] = time.monotonic, heartbeat: float = HEARTBEAT
    ) -> None:
        """Read lines from ``fd`` until end of file (never, for the FIFO opened read-write)."""
        buffer = b""
        skipping = False
        last = beat = clock()
        self.heartbeat()
        while True:
            wait = MATCH_BEAT if self.fresh else READ_TIMEOUT
            ready, _, _ = select.select([fd], [], [], wait)
            chunk = os.read(fd, 1 << 16) if ready else b""
            if ready and not chunk:
                break
            buffer += chunk
            while True:
                end = buffer.find(b"\n")
                if end < 0:
                    break
                line, buffer = buffer[:end], buffer[end + 1 :]
                if skipping:
                    skipping = False
                else:
                    self.line(line)
            if len(buffer) > MAX_LINE:
                buffer, skipping = b"", True
                self.counts["dropped"] += 1
            now = clock()
            if now - last >= heartbeat:
                self.reload()
                self.heartbeat()
                last = beat = now
            elif self.fresh and now - beat >= MATCH_BEAT:
                self.heartbeat()
                beat = now
        if buffer and not skipping:
            self.line(buffer)
        self.heartbeat()


def ensure_fifo(path: str, restart_eslogger: Callable[[], None] | None = None) -> None:
    """Make ``path`` a FIFO owned by us, mode 0600.

    If something else is there (launchd creates a regular file when eslogger
    starts first), replace it and restart eslogger so it writes to the FIFO.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        os.mkfifo(path, 0o600)
        return
    if stat.S_ISFIFO(info.st_mode) and info.st_uid == os.geteuid():
        Path(path).chmod(0o600)
        return
    Path(path).unlink()
    os.mkfifo(path, 0o600)
    if restart_eslogger is not None:
        restart_eslogger()


def cap_log(path: str, limit: int = ERR_LOG_BYTES) -> None:
    """Empty eslogger's stderr log when it grows past ``limit``. Never reads it."""
    with contextlib.suppress(OSError):
        info = os.lstat(path)
        if stat.S_ISREG(info.st_mode) and info.st_size > limit:
            os.truncate(path, 0)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="honeyjar-esfilter")
    parser.add_argument("--paths", required=True, help="root-owned decoy path list (JSON)")
    parser.add_argument("--fifo", required=True, help="FIFO that eslogger writes to")
    parser.add_argument("--out", required=True, help="root-owned folder for events and status")
    parser.add_argument("--uid", required=True, type=int, help="user who reads the events")
    parser.add_argument("--gid", required=True, type=int)
    parser.add_argument("--label", required=True, help="launchd label of the eslogger daemon")
    parser.add_argument("--err-log", help="eslogger's stderr log, kept under 256 KiB")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if os.geteuid() != 0:
        print("honeyjar-esfilter: must run as root (from its launch daemon)", file=sys.stderr)
        return 2

    def restart() -> None:
        subprocess.run(  # noqa: S603 - fixed program and label from the plist
            [LAUNCHCTL, "kickstart", "-k", f"system/{args.label}"], check=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip

    try:
        ensure_fifo(args.fifo, restart)
        output = Output(args.out, args.uid, args.gid, owner=0)
        filt = Filter(args.paths, output, owner=0, err_log=args.err_log)
    except (OSError, ValueError, UntrustedError) as exc:
        print(f"honeyjar-esfilter: {exc}", file=sys.stderr)
        return 1
    # Read-write keeps a writer open, so eslogger restarts never end the stream.
    fd = os.open(args.fifo, os.O_RDWR | _NOFOLLOW)
    try:
        filt.run(fd)
    finally:
        output.close()
        os.close(fd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
