"""Planting, removing and watching decoys.

Planting goes through the same machinery as ``honeyjar harden``: each decoy
is an action in a backup run, files that already exist are backed up
(encrypted) before they change, and removal restores them from that backup.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

from honeyjar.backup import BackupError, Backups, Run, backup_dir
from honeyjar.detectors.base import ScanContext
from honeyjar.files import atomic_write, ensure_private_dir, write_private
from honeyjar.harden import Action, Kind, apply_actions, mark_restored, undo_entry
from honeyjar.redact import fingerprint
from honeyjar.tripwire.alerts import AccessEvent, Alert, Notifier, notify, record
from honeyjar.tripwire.decoys import PlannedDecoy, strip_aws_profile, strip_npm_scope
from honeyjar.tripwire.registry import TRIPWIRE_DIR, Decoy, Registry, now_text
from honeyjar.tripwire.sources import AtimeSource, InotifySource

TEST_MARKER = TRIPWIRE_DIR / "test.json"
TEST_WINDOW = timedelta(seconds=60)

#: The simulated worm: reads each file it is given and counts credential-shaped
#: strings, like a harvester would. No network, no writes, prints only counts.
WORM = r"""
import re, sys
pattern = re.compile(
    rb"AKIA[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z]{36}|npm_[0-9A-Za-z]{36}"
    rb"|sk_live_[0-9A-Za-z]{24,}|postgres://\S+"
)
found = 0
for name in sys.argv[1:]:
    with open(name, "rb") as handle:
        found += len(pattern.findall(handle.read()))
print(f"simulated worm: read {len(sys.argv) - 1} files, found {found} credential-shaped strings")
"""


class Source(Protocol):
    backend: str
    overflowed: bool

    def watch(self, decoys: dict[str, Path]) -> list[str]: ...
    def read(self, timeout: float) -> list[AccessEvent]: ...
    def close(self) -> None: ...


# --- planting ----------------------------------------------------------------------------


def to_actions(planned: Sequence[PlannedDecoy], hasher: Callable[[bytes], str]) -> list[Action]:
    actions = []
    for number, decoy in enumerate(planned, start=1):
        planned_hash = None if decoy.creates else hasher(decoy.path.read_bytes())
        actions.append(Action(
            id=number, kind=Kind.TRIPWIRE, path=decoy.path, change=decoy.change,
            reason=decoy.reason, edit=decoy.edit, planned_hash=planned_hash,
            creates=decoy.creates, key=decoy.id, note=decoy.note,
        ))  # fmt: skip
    return actions


@dataclass
class PlantResult:
    planted: list[Decoy] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    run_id: str | None = None


def plant(
    ctx: ScanContext,
    planned: Sequence[PlannedDecoy],
    actions: Sequence[Action],
    backups: Backups,
    *,
    now: datetime | None = None,
) -> PlantResult:
    """Apply the chosen decoy actions in one backup run and record them in the registry."""
    by_id = {p.id: p for p in planned}
    outcome = apply_actions(actions, ctx, backups, now=now)
    result = PlantResult(skipped=[(a.key, reason) for a, reason in outcome.skipped])
    if outcome.run is None:
        return result
    run = outcome.run
    result.run_id = run.id
    registry = Registry.load(ctx.home)
    for action, _ in outcome.applied:
        decoy = by_id[action.key]
        rel = decoy.path.relative_to(ctx.home).as_posix()
        entry = max(e.index for e in run.entries if e.path == rel)
        record_ = Decoy(
            id=decoy.id, kind=decoy.kind, path=rel, whole_file=decoy.whole_file,
            fingerprints=[fingerprint(v, ctx.key) for v in decoy.values],
            planted_at=now_text(now), run_id=run.id, entry=entry, detail=decoy.detail,
        )  # fmt: skip
        if decoy.whole_file:
            record_.armed_atime_ns = AtimeSource.arm(decoy.path)
            info = decoy.path.stat(follow_symlinks=False)
            record_.size, record_.mtime_ns = info.st_size, info.st_mtime_ns
        registry.decoys.append(record_)
        result.planted.append(record_)
    registry.save()
    return result


# --- removal ---------------------------------------------------------------------------


def remove(
    ctx: ScanContext, decoys: Sequence[Decoy], backups: Backups, *, force: bool = False
) -> list[tuple[Decoy, str | None]]:
    """Remove decoys: restore from the backup run, or cut them out of a changed file.

    Each decoy is marked ``removing`` first, so a running watcher ignores
    honeyjar's own reads while it restores the file.
    """
    home = ctx.home
    registry = Registry.load(home)
    targets = [d for d in registry.decoys if d.id in {x.id for x in decoys}]
    for decoy in targets:
        decoy.state = "removing"
    registry.save()
    results: list[tuple[Decoy, str | None]] = []
    for decoy in targets:
        try:
            problem = _remove_one(ctx, decoy, backups, force=force)
        except (OSError, BackupError) as exc:
            problem = str(exc) or type(exc).__name__
        if problem is None:
            registry.decoys.remove(decoy)
        else:
            decoy.state = "active"
        results.append((decoy, problem))
    registry.save()
    return results


def _remove_one(ctx: ScanContext, decoy: Decoy, backups: Backups, *, force: bool) -> str | None:
    run = Run.load(backup_dir(ctx.home) / decoy.run_id)
    entry = run.entries[decoy.entry]
    if entry.state == "restored":
        return None
    problem = undo_entry(run, entry, ctx.home, backups, force=force)
    if problem is None or decoy.whole_file:
        return problem
    # The file changed since planting (npm or AWS settings added, say): cut out only the decoy.
    path = decoy.file(ctx.home)
    if path.is_symlink() or not path.is_file():
        return problem
    text = path.read_text(encoding="utf-8")

    def ours(value: str) -> bool:
        return fingerprint(value.strip(), ctx.key) in decoy.fingerprints

    strip = strip_npm_scope if decoy.kind == "npm-scope" else strip_aws_profile
    stripped = strip(text, decoy.detail, ours)
    if stripped is not None:
        atomic_write(path, stripped.encode("utf-8"))
    mark_restored(run, entry)
    return None


# --- alerts ----------------------------------------------------------------------------


def _marker_active(home: Path) -> bool:
    path = home / TEST_MARKER
    try:
        until = json.loads(path.read_text(encoding="utf-8"))["until"]
        return datetime.now(UTC) < datetime.fromisoformat(until)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def handle(
    home: Path,
    registry: Registry,
    event: AccessEvent,
    *,
    notifier: Notifier | None = notify,
    include_benign: bool = False,
    test: bool | None = None,
) -> Alert | None:
    """Log and notify one event, unless its decoy is gone or being removed."""
    decoy = registry.get(event.decoy_id)
    if decoy is None or decoy.state != "active":
        return None
    is_test = _marker_active(home) if test is None else test
    return record(home, event, test=is_test, include_benign=include_benign, notifier=notifier)


def check(
    home: Path, *, notifier: Notifier | None = notify, include_benign: bool = False
) -> list[Alert]:
    """Compare access times with the registry, log reads since the last check, re-arm."""
    registry = Registry.load(home)
    events = AtimeSource().check(registry.active(), home)
    registry.save()
    alerts = [handle(home, registry, e, notifier=notifier, include_benign=include_benign)
              for e in events]  # fmt: skip
    return [a for a in alerts if a is not None]


def watched_paths(registry: Registry, home: Path) -> dict[str, Path]:
    return {d.id: d.file(home) for d in registry.active() if d.watched}


def watch(
    home: Path,
    source: Source,
    *,
    stop: Callable[[], bool],
    on_alert: Callable[[Alert], None] = lambda _alert: None,
    on_problem: Callable[[str], None] = lambda _problem: None,
    notifier: Notifier | None = notify,
    include_benign: bool = False,
    refresh: float = 5.0,
) -> None:
    """Report reads of watched decoys until ``stop()``; picks up planted and removed decoys."""
    registry = Registry.load(home)
    for problem in source.watch(watched_paths(registry, home)):
        on_problem(problem)
    last = time.monotonic()
    while not stop():
        events = source.read(timeout=1.0)
        if events or time.monotonic() - last > refresh:
            registry = Registry.load(home)
            for problem in source.watch(watched_paths(registry, home)):
                on_problem(problem)
            last = time.monotonic()
        if source.overflowed:
            on_problem("the kernel event queue overflowed; some reads may have been missed")
            source.overflowed = False
        for event in events:
            alert = handle(home, registry, event, notifier=notifier, include_benign=include_benign)
            if alert is not None:
                on_alert(alert)


# --- tripwire test ---------------------------------------------------------------------


@dataclass
class WormReport:
    backend: str
    worm_output: str
    alerts: list[Alert]
    expected: list[str]

    @property
    def counts(self) -> dict[str, int]:
        found = dict.fromkeys(self.expected, 0)
        for alert in self.alerts:
            if alert.decoy in found and alert.ignored is None:
                found[alert.decoy] += 1
        return found

    @property
    def passed(self) -> bool:
        return all(n == 1 for n in self.counts.values())


def inotify_or_none(platform: str | None = None) -> InotifySource | None:
    if (platform or sys.platform) != "linux":
        return None
    try:
        return InotifySource()
    except OSError:
        return None


def run_test(
    home: Path,
    *,
    source: Source | None = None,
    notifier: Notifier | None = notify,
    settle: float = 0.5,
) -> WormReport:
    """Run the simulated worm against the watched decoys and collect the alerts it causes."""
    registry = Registry.load(home)
    watched = [d for d in registry.active() if d.watched]
    if not watched:
        raise ValueError("no watched decoys; plant some with `honeyjar tripwire plant --apply`")
    paths = watched_paths(registry, home)
    if source is not None:
        source.watch(paths)
    else:
        for decoy in watched:  # arm now, so only the worm's reads count
            decoy.armed_atime_ns = AtimeSource.arm(decoy.file(home))
        registry.save()
    marker = home / TEST_MARKER
    ensure_private_dir(marker.parent, home)
    with contextlib.suppress(FileNotFoundError):
        marker.unlink()
    write_private(marker, json.dumps({"until": (datetime.now(UTC) + TEST_WINDOW).isoformat()}))
    try:
        worm = subprocess.run(  # noqa: S603 - our own interpreter and fixed script
            [sys.executable, "-I", "-S", "-c", WORM, *map(str, paths.values())],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, check=False,
            env={"PATH": os.defpath},
        )  # fmt: skip
        if source is not None:
            events: list[AccessEvent] = []
            deadline = time.monotonic() + max(settle * 6, 3.0)
            while time.monotonic() < deadline:
                batch = source.read(timeout=settle)
                events += batch
                if not batch and {e.decoy_id for e in events} >= set(paths):
                    break
            backend = source.backend
        else:
            events = AtimeSource().check(watched, home)
            registry.save()
            backend = "atime"
        handled = [handle(home, registry, e, notifier=notifier, test=True) for e in events]
        alerts = [a for a in handled if a is not None]
    finally:
        with contextlib.suppress(FileNotFoundError):
            marker.unlink()
    output = worm.stdout.strip() or f"simulated worm exited with code {worm.returncode}"
    return WormReport(backend, output, alerts, list(paths))
