"""Before/after comparison of two snapshots, matched by fingerprint."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from honeyjar.models import Risk
from honeyjar.snapshots import KeyMismatchError, Snapshot, SnapshotFinding


@dataclass(frozen=True, slots=True)
class Change:
    fingerprint: str
    source: str
    credential_type: str
    paths: tuple[str, ...]
    before: Risk | None
    after: Risk | None
    #: The current risk, or the last known one for a fixed finding.
    risk: Risk


@dataclass(frozen=True, slots=True)
class SnapshotDiff:
    before: Snapshot
    after: Snapshot
    fixed: tuple[Change, ...]
    new: tuple[Change, ...]
    risk_changed: tuple[Change, ...]
    unchanged: tuple[Change, ...]

    @property
    def score_change(self) -> int:
        return self.after.score - self.before.score


def _by_fingerprint(findings: Iterable[SnapshotFinding]) -> dict[str, list[SnapshotFinding]]:
    grouped: dict[str, list[SnapshotFinding]] = {}
    for finding in findings:
        grouped.setdefault(finding.fingerprint, []).append(finding)
    return grouped


def _worst(entries: list[SnapshotFinding]) -> SnapshotFinding:
    return sorted(entries, key=lambda f: (-f.risk.rank, f.path))[0]


def _sorted(changes: list[Change]) -> tuple[Change, ...]:
    return tuple(
        sorted(changes, key=lambda c: (-c.risk.rank, c.source, c.credential_type, c.paths))
    )


def compare(before: Snapshot, after: Snapshot) -> SnapshotDiff:
    """Classify each fingerprint as fixed, new, risk changed or unchanged.

    The same secret in several files counts once, at its highest risk.
    Raises KeyMismatchError if the snapshots used different fingerprint keys.
    """
    if before.key_id != after.key_id:
        raise KeyMismatchError(
            f"snapshots {before.id} and {after.id} were made with different fingerprint "
            "keys, so their fingerprints cannot be matched"
        )
    old, new = _by_fingerprint(before.findings), _by_fingerprint(after.findings)
    buckets: dict[str, list[Change]] = {"fixed": [], "new": [], "changed": [], "same": []}
    for fp in old.keys() | new.keys():
        was = _worst(old[fp]) if fp in old else None
        now = _worst(new[fp]) if fp in new else None
        shown = now or was
        if shown is None:  # pragma: no cover - fp comes from one of the two maps
            continue
        paths = tuple(sorted({f.path for f in (new.get(fp) or old[fp])}))
        change = Change(
            fp,
            shown.source,
            shown.credential_type,
            paths,
            was.risk if was else None,
            now.risk if now else None,
            shown.risk,
        )
        if now is None:
            buckets["fixed"].append(change)
        elif was is None:
            buckets["new"].append(change)
        elif was.risk is not now.risk:
            buckets["changed"].append(change)
        else:
            buckets["same"].append(change)
    return SnapshotDiff(
        before,
        after,
        fixed=_sorted(buckets["fixed"]),
        new=_sorted(buckets["new"]),
        risk_changed=_sorted(buckets["changed"]),
        unchanged=_sorted(buckets["same"]),
    )
