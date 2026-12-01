"""Alerts: an append-only log under ~/.honeyjar and a desktop notification.

Each alert is one JSON line in ``<home>/.honeyjar/tripwire/alerts.log``
(mode 0600, opened with O_APPEND so lines are only ever added): the time,
the decoy, what was seen, and the process when the backend can tell.
Nothing in an alert comes from the decoy's content.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from honeyjar.files import ensure_private_dir
from honeyjar.tripwire.registry import TIME_FORMAT, TRIPWIRE_DIR

ALERT_LOG = TRIPWIRE_DIR / "alerts.log"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NOTIFY_TIMEOUT = 5

#: Programs that read files for indexing, backup, sync, scanning or editing.
#: A read by one of these is logged as ignored and does not notify.
BENIGN_READERS = frozenset({
    # macOS
    "mds", "mds_stores", "mdworker", "mdworker_shared", "backupd", "backupd-helper",
    "fseventsd", "bird", "cloudd", "fileproviderd", "Dropbox", "XProtect",
    "XprotectService", "MRT", "quicklookd", "QuickLookUIService", "revisiond",
    # Linux indexers, backup, sync and antivirus
    "tracker-miner-fs", "tracker-miner-fs-3", "tracker-extract", "tracker-extract-3",
    "baloo_file", "baloo_file_extractor", "updatedb", "plocate", "mlocate", "locate",
    "deja-dup", "duplicity", "restic", "borg", "rsync", "rclone", "syncthing",
    "dropbox", "insync", "nextcloud", "owncloud", "megasync", "clamd", "clamscan",
    "clamdscan", "freshclam",
    # editors and viewers
    "code", "code-insiders", "cursor", "vim", "nvim", "vi", "emacs", "nano", "gedit",
    "kate", "less", "more", "subl", "TextEdit",
})  # fmt: skip


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    pid: int
    name: str
    exe: str | None = None


@dataclass(frozen=True, slots=True)
class AccessEvent:
    decoy_id: str
    kind: str  # open | read | atime | missing | moved
    time: datetime
    backend: str  # inotify | atime | fake
    process: ProcessInfo | None = None


def is_benign(process: ProcessInfo | None) -> bool:
    return process is not None and process.name in BENIGN_READERS


Notifier = Callable[[str, str], None]


def run_notifier(argv: list[str]) -> None:
    """Run a notification command. Tests replace this."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(  # noqa: S603 - fixed program, message passed as an argument
            argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=_NOTIFY_TIMEOUT,
            check=False,
        )  # fmt: skip


OSASCRIPT = "/usr/bin/osascript"


def notify_send() -> str | None:
    """Path of notify-send, if installed. Tests replace this."""
    return shutil.which("notify-send")


def notifier_available(platform: str | None = None) -> bool:
    """Whether :func:`notify` can show anything here: osascript on macOS, notify-send on Linux."""
    if (platform or sys.platform) == "darwin":
        return Path(OSASCRIPT).is_file()
    return notify_send() is not None


def no_notifier_warning(log: str) -> str:
    """One line for terminals where notify() is a no-op. ``log`` is the log path as shown."""
    return (
        "desktop notifications unavailable: install libnotify-bin / notify-send; "
        f"alerts are still written to {log}"
    )


def notify(title: str, message: str, platform: str | None = None) -> None:
    """Desktop notification: osascript on macOS, notify-send on Linux; no-op if missing."""
    if (platform or sys.platform) == "darwin":
        # The text goes in as arguments, so quotes in it cannot change the script.
        run_notifier([OSASCRIPT, "-e", "on run argv",
                      "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
                      "-e", "end run", title, message])  # fmt: skip
    elif sendr := notify_send():
        run_notifier([sendr, "--urgency=critical", "--app-name=honeyjar", title, message])


@dataclass(frozen=True, slots=True)
class Alert:
    time: str
    decoy: str
    event: str
    backend: str
    process: dict[str, Any] | None
    test: bool = False
    ignored: str | None = None

    @property
    def summary(self) -> str:
        if self.event in {"missing", "moved"}:
            return f"{self.decoy} was {'deleted' if self.event == 'missing' else 'moved'}"
        who = "an unknown process"
        if self.process:
            who = f"{self.process['name']} (pid {self.process['pid']})"
        return f"{self.decoy} was read by {who}"


class AlertLog:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.path = home / ALERT_LOG

    def append(self, alert: Alert) -> None:
        ensure_private_dir(self.path.parent, self.home)
        line = json.dumps(asdict(alert))
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.write(fd, (line + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def read(self) -> list[Alert]:
        if not self.path.is_file() or self.path.is_symlink():
            return []
        alerts = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                alerts.append(Alert(**json.loads(line)))
            except (ValueError, TypeError):
                continue
        return alerts


def record(
    home: Path,
    event: AccessEvent,
    *,
    test: bool = False,
    include_benign: bool = False,
    notifier: Notifier | None = notify,
) -> Alert:
    """Log ``event`` and notify, unless it came from a known benign reader."""
    process = None
    if event.process is not None:
        process = {"name": event.process.name, "pid": event.process.pid,
                   "exe": event.process.exe}  # fmt: skip
    ignored = None
    if is_benign(event.process) and not include_benign:
        ignored = f"benign reader {event.process.name}"  # type: ignore[union-attr]
    alert = Alert(
        time=event.time.astimezone(UTC).strftime(TIME_FORMAT), decoy=event.decoy_id,
        event=event.kind, backend=event.backend, process=process, test=test, ignored=ignored,
    )  # fmt: skip
    AlertLog(home).append(alert)
    if ignored is None and notifier is not None:
        title = "honeyjar tripwire test" if test else "honeyjar: decoy credential touched"
        notifier(title, alert.summary + ("" if test else ". Rotate your real credentials."))
    return alert


def now() -> datetime:
    return datetime.now(UTC)
