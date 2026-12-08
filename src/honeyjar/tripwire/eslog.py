"""The unprivileged side of macOS live monitoring: parse what the root filter kept.

The root filter (:mod:`honeyjar.tripwire.esfilter`) copies eslogger lines that
mention a decoy path into ``events.jsonl``. This module tails that file,
parses each line, matches target paths to decoys exactly and turns them into
:class:`AccessEvent` objects for the usual alert path (benign readers, log,
notification).

eslogger's JSON is modelled on Apple's ``es_message_t`` but is "NOT API"
(``man eslogger``), so every field is optional and a line that does not
parse is counted and skipped.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from honeyjar.files import ensure_private_dir, write_private
from honeyjar.tripwire.alerts import AccessEvent, ProcessInfo
from honeyjar.tripwire.benign import ENDPOINT_SECURITY
from honeyjar.tripwire.esfilter import EVENTS

FREAD = 0x1  # es_event_open_t.fflag uses kernel FREAD/FWRITE, not O_RDONLY
DATA_VOLUME = "/System/Volumes/Data"
_FRACTION = re.compile(r"(\.\d{6})\d+")

#: eslogger event name -> (path field in its body, kind of access).
TARGETS: dict[str, tuple[str, str]] = {
    "open": ("file", "open"),
    "clone": ("source", "copied"),
    "copyfile": ("source", "copied"),
    "link": ("source", "linked"),
    "rename": ("source", "moved"),
    "unlink": ("target", "missing"),
}
#: The events the eslogger daemon subscribes to.
SUBSCRIBED = tuple(TARGETS)


def _get(data: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def normalize(path: str) -> str:
    """The path as the user sees it: without the APFS Data volume prefix."""
    if path.startswith(DATA_VOLUME + "/"):
        return path[len(DATA_VOLUME) :]
    return path


def parse_time(value: Any) -> datetime:
    """eslogger's ``time`` as an aware datetime; now if it is missing or unreadable."""
    if isinstance(value, str):
        with contextlib.suppress(ValueError):
            parsed = datetime.fromisoformat(_FRACTION.sub(r"\1", value).replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(UTC)


def process_info(data: Any) -> ProcessInfo | None:
    """The acting process from an ``es_process_t`` object."""
    if not isinstance(data, dict):
        return None
    pid = _int(_get(data, "audit_token", "pid"))
    exe = _get(data, "executable", "path")
    if pid is None:
        return None
    exe = exe if isinstance(exe, str) else None
    ppid = _int(_get(data, "parent_audit_token", "pid"))
    if ppid is None:
        ppid = _int(data.get("ppid"))
    signing = data.get("signing_id")
    team = data.get("team_id")
    platform = data.get("is_platform_binary")
    return ProcessInfo(
        pid=pid, name=Path(exe).name if exe else "unknown", exe=exe, ppid=ppid,
        responsible_pid=_int(_get(data, "responsible_audit_token", "pid")),
        signing_id=signing if isinstance(signing, str) else "",
        team_id=team if isinstance(team, str) and team else None,
        platform_binary=platform if isinstance(platform, bool) else None,
    )  # fmt: skip


@dataclass(frozen=True, slots=True)
class Access:
    """One decoy-relevant access in an eslogger line."""

    path: str
    kind: str
    time: datetime
    process: ProcessInfo | None


def parse_line(line: bytes | str) -> list[Access] | None:
    """Accesses in one eslogger line, or None if it is not an eslogger event."""
    try:
        data = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        return None
    event = _get(data, "event")
    if not isinstance(event, dict):
        return None
    when = parse_time(data.get("time"))
    process = process_info(data.get("process"))
    found = []
    for name, body in event.items():
        if name not in TARGETS or not isinstance(body, dict):
            continue
        field, kind = TARGETS[name]
        path = _get(body, field, "path")
        if not isinstance(path, str) or _get(body, field, "path_truncated") is True:
            continue
        if name == "open":
            fflag = _int(body.get("fflag"))
            kind = "write" if fflag is not None and not fflag & FREAD else "open"
        found.append(Access(normalize(path), kind, when, process))
    return found


def decoy_lookup(decoys: Mapping[str, Path]) -> dict[str, str]:
    """Each decoy's path, as given and resolved, to its ID."""
    lookup = {}
    for decoy_id, path in decoys.items():
        for variant in {str(path), os.path.realpath(path)}:
            lookup[normalize(variant)] = decoy_id
    return lookup


def parent_exe(pid: int) -> str | None:
    """The executable of a running process, via ps(1). Best effort: it may have exited."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        done = subprocess.run(  # noqa: S603 - fixed program, numeric argument
            ["/bin/ps", "-o", "comm=", "-p", str(pid)], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=2, check=False,
        )  # fmt: skip
        return done.stdout.strip() or None
    return None


class LogTail:
    """New complete lines of events.jsonl, across rotation to events.jsonl.1.

    The position (inode and offset) is saved, so a restarted agent picks up
    where it stopped and still reports reads that happened while it was down.
    """

    def __init__(self, folder: Path, state: Path, home: Path) -> None:
        self.current = folder / EVENTS
        self.rotated = folder / (EVENTS + ".1")
        self.state, self.home = state, home
        self.inode: int | None = None
        self.offset = 0
        with contextlib.suppress(OSError, ValueError, TypeError, KeyError):
            saved = json.loads(state.read_text(encoding="utf-8"))
            self.inode, self.offset = saved["inode"], int(saved["offset"])

    def _save(self) -> None:
        ensure_private_dir(self.state.parent, self.home)
        write_private(self.state, json.dumps({"inode": self.inode, "offset": self.offset}))

    @staticmethod
    def _read(path: Path, offset: int, *, whole: bool) -> tuple[list[bytes], int]:
        with path.open("rb") as handle:
            handle.seek(offset)
            data = handle.read()
        end = len(data) if whole else data.rfind(b"\n") + 1
        lines = [ln for ln in data[:end].splitlines() if ln.strip()]
        return lines, offset + end

    def lines(self) -> list[bytes]:
        before = (self.inode, self.offset)
        try:
            info: os.stat_result | None = self.current.stat()
        except FileNotFoundError:
            info = None
        lines: list[bytes] = []
        if self.inode is not None and (info is None or info.st_ino != self.inode):
            with contextlib.suppress(OSError):
                if self.rotated.stat().st_ino == self.inode:
                    lines += self._read(self.rotated, self.offset, whole=True)[0]
            self.inode, self.offset = None, 0
        if info is not None:
            if self.inode is None or info.st_size < self.offset:
                self.inode, self.offset = info.st_ino, 0
            new, self.offset = self._read(self.current, self.offset, whole=False)
            lines += new
        if (self.inode, self.offset) != before:
            self._save()
        return lines


class EsloggerSource:
    """A tripwire event source over the root filter's output (see ``core.Source``)."""

    backend = ENDPOINT_SECURITY

    def __init__(
        self,
        tail: LogTail,
        *,
        parent: Callable[[int], str | None] | None = None,
        poll: float = 0.25,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.tail, self.parent, self.poll, self.sleep = tail, parent, poll, sleep
        self.lookup: dict[str, str] = {}
        self.overflowed = False
        self.malformed = 0

    def watch(self, decoys: Mapping[str, Path]) -> list[str]:
        self.lookup = decoy_lookup(decoys)
        return []

    def events(self, lines: Iterable[bytes]) -> list[AccessEvent]:
        events = []
        for line in lines:
            accesses = parse_line(line)
            if accesses is None:
                self.malformed += 1
                continue
            for access in accesses:
                decoy_id = self.lookup.get(access.path)
                if decoy_id is None:
                    continue
                process = access.process
                if process is not None and process.ppid is not None:
                    parent = (self.parent or parent_exe)(process.ppid)
                    if parent:
                        process = replace(process, parent_exe=parent)
                events.append(AccessEvent(decoy_id, access.kind, access.time, self.backend,
                                          process))  # fmt: skip
        return events

    def read(self, timeout: float) -> list[AccessEvent]:
        deadline = time.monotonic() + timeout
        while True:
            lines = self.tail.lines()
            if lines or time.monotonic() >= deadline:
                return self.events(lines)
            self.sleep(self.poll)

    def close(self) -> None:
        pass
