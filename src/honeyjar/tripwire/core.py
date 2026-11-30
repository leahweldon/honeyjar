"""Planting, removing and watching decoys.

Planting goes through the same machinery as ``honeyjar harden``: each decoy
is an action in a backup run, files that already exist are backed up
(encrypted) before they change, and removal restores them from that backup.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Protocol

from honeyjar.backup import BackupError, Backups, Run, backup_dir
from honeyjar.detectors.base import ScanContext
from honeyjar.files import atomic_write
from honeyjar.harden import Action, Kind, apply_actions, mark_restored, undo_entry
from honeyjar.redact import fingerprint
from honeyjar.tripwire.alerts import AccessEvent, Alert, Notifier, notify, record
from honeyjar.tripwire.decoys import PlannedDecoy, strip_aws_profile, strip_npm_scope
from honeyjar.tripwire.registry import Decoy, Registry, now_text
from honeyjar.tripwire.sources import AtimeSource, InotifySource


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


def handle(
    home: Path,
    registry: Registry,
    event: AccessEvent,
    *,
    notifier: Notifier | None = notify,
    include_benign: bool = False,
    test: bool = False,
) -> Alert | None:
    """Log and notify one event, unless its decoy is gone or being removed."""
    decoy = registry.get(event.decoy_id)
    if decoy is None or decoy.state != "active":
        return None
    return record(home, event, test=test, include_benign=include_benign, notifier=notifier)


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


def inotify_or_none(platform: str | None = None) -> InotifySource | None:
    if (platform or sys.platform) != "linux":
        return None
    try:
        return InotifySource()
    except OSError:
        return None
