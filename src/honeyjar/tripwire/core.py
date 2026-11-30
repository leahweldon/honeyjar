"""Planting, removing and watching decoys.

Planting goes through the same machinery as ``honeyjar harden``: each decoy
is an action in a backup run, files that already exist are backed up
(encrypted) before they change, and removal restores them from that backup.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from honeyjar.backup import BackupError, Backups, Run, backup_dir
from honeyjar.detectors.base import ScanContext
from honeyjar.files import atomic_write
from honeyjar.harden import Action, Kind, apply_actions, mark_restored, undo_entry
from honeyjar.redact import fingerprint
from honeyjar.tripwire.decoys import PlannedDecoy, strip_aws_profile, strip_npm_scope
from honeyjar.tripwire.registry import Decoy, Registry, now_text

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
