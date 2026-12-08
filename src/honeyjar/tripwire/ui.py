"""Terminal output for ``honeyjar tripwire``."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from honeyjar.models import PathView
from honeyjar.tripwire.alerts import Alert
from honeyjar.tripwire.decoys import PlannedDecoy
from honeyjar.tripwire.registry import Decoy

RECENT_ALERTS = 10
BACKENDS = {
    "inotify": "inotify (live events)",
    "endpoint-security": "Endpoint Security (live events, eslogger)",
    "atime": "access times",
    "fake": "test events",
}
#: Backends that see each access as it happens, as named after the event.
LIVE = {"inotify": "inotify", "endpoint-security": "Endpoint Security"}
EVENTS = {
    "open": "opened",
    "read": "read",
    "write": "opened for writing",
    "copied": "copied",
    "linked": "hard-linked",
    "atime": "read since the last check (access time)",
    "missing": "deleted",
    "moved": "moved or renamed",
}
ACCESSES = frozenset({"open", "read", "write", "copied", "linked"})
SERVICE_NAME = "honeyjar-tripwire.service"


def _table(*columns: str) -> Table:
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
    for column in columns:
        table.add_column(column, overflow="fold")
    return table


def watching(kind: str, whole_file: bool) -> str:
    if whole_file:
        return "watched"
    if kind == "canary-aws":
        return "canary: canarytokens.org emails you when used"
    return "bait only: shares a file with real settings"


def render_plan(
    planned: Sequence[PlannedDecoy], notes: Sequence[str], view: PathView, console: Console
) -> None:
    if planned:
        console.print(Text("Decoys to plant", style="bold"))
        for number, decoy in enumerate(planned, start=1):
            console.print(Text.assemble(f"{number:>3}  ", (decoy.id, "bold")))
            console.print(f"     File       {view.show(decoy.path)}", markup=False)
            console.print(f"     Change     {decoy.change}", markup=False)
            console.print(f"     Detection  {watching(decoy.kind, decoy.whole_file)}",
                          markup=False)  # fmt: skip
            console.print(f"     Why        {decoy.reason}. {decoy.note}", markup=False)
    else:
        console.print("No decoys to plant.")
    for note in notes:
        console.print(Text(f"  skipped {note}", style="dim"))


def decoy_state(decoy: Decoy, home: Path) -> str:
    """present, missing or changed, from file metadata only (decoys are never opened)."""
    path = decoy.file(home)
    if not os.path.lexists(path):
        return "missing"
    if not decoy.whole_file:
        return "present"
    info = path.stat(follow_symlinks=False)
    if (info.st_size, info.st_mtime_ns) != (decoy.size, decoy.mtime_ns):
        return "changed since planting"
    return "present"


def render_status(
    decoys: Sequence[Decoy],
    alerts: Sequence[Alert],
    home: Path,
    view: PathView,
    console: Console,
    detection: str,
) -> None:
    if not decoys:
        console.print("No decoys planted. Plant some with `honeyjar tripwire plant`.")
    else:
        table = _table("ID", "Planted (UTC)", "Detection", "State")
        for decoy in decoys:
            shown = decoy.id if decoy.whole_file else f"{decoy.id} in {view.show(decoy.file(home))}"
            state = decoy_state(decoy, home)
            if decoy.state != "active":
                state += f" ({decoy.state})"
            planted = decoy.planted_at.replace("T", " ").rstrip("Z")
            table.add_row(shown, planted, watching(decoy.kind, decoy.whole_file), state)
        console.print(table)
    console.print(Text(f"\n{detection}", style="dim"))
    recent = [a for a in alerts if a.ignored is None][-RECENT_ALERTS:]
    ignored = sum(1 for a in alerts if a.ignored is not None)
    console.print(Text("\nRecent alerts", style="bold"))
    if not recent:
        console.print("  none")
    for alert in recent:
        console.print(Text(f"  {alert_line(alert)}", style="dim" if alert.test else "red"))
    if ignored:
        console.print(Text(f"  {ignored} read(s) by known benign readers ignored "
                           "(see the alert log)", style="dim"))  # fmt: skip


def process_text(process: dict[str, Any]) -> str:
    """``name pid N (exe)``, plus signing and parent details when the backend has them."""
    text = f"{process['name']} pid {process['pid']}"
    if process.get("exe"):
        text += f" ({process['exe']})"
    if "signing_id" in process:
        text += f", signing ID {process['signing_id'] or 'unsigned'}"
        if process.get("team_id"):
            text += f", team {process['team_id']}"
    if process.get("ppid") is not None:
        text += f", parent pid {process['ppid']}"
        if process.get("parent_exe"):
            text += f" ({process['parent_exe']})"
    if process.get("responsible_pid") not in (None, process["pid"], process.get("ppid")):
        text += f", responsible pid {process['responsible_pid']}"
    return text


def alert_line(alert: Alert) -> str:
    when = alert.time.replace("T", " ").rstrip("Z")
    process = f", {process_text(alert.process)}" if alert.process else ""
    test = " [test]" if alert.test else ""
    ignored = f" (ignored: {alert.ignored})" if alert.ignored else ""
    event = EVENTS.get(alert.event, alert.event)
    if alert.event in ACCESSES and alert.backend in LIVE:
        event += f" ({LIVE[alert.backend]})"
    return f"{when} UTC  {alert.decoy} {event}{process}{test}{ignored}"


def systemd_unit(executable: str, home: Path | None) -> str:
    """A systemd user service running ``tripwire watch``."""
    home_arg = f' --home "{home}"' if home is not None else ""
    return (
        "[Unit]\n"
        "Description=honeyjar tripwire: alert when decoy credentials are read\n\n"
        "[Service]\n"
        f'ExecStart="{executable}" tripwire watch{home_arg}\n'
        "Restart=on-failure\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )
