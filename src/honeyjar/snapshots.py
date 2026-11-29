"""Scan snapshots: metadata only, for before/after comparison.

A snapshot holds the time, honeyjar version, score, the public ID of the
fingerprint key and, per finding, its source, credential type, risk, displayed
path and keyed fingerprint. It never holds previews, raw values, line numbers,
the key itself or absolute home paths.

Schema 1 snapshots used unkeyed fingerprints and are no longer read.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from honeyjar import __version__
from honeyjar.files import ensure_private_dir, write_private
from honeyjar.models import Risk, ScanResult
from honeyjar.score import compute_score

SCHEMA_VERSION = 2
SNAPSHOT_DIR = Path(".honeyjar/snapshots")
MAX_SNAPSHOT_BYTES = 5 * 1024 * 1024
_ID_FORMAT = "%Y%m%dT%H%M%SZ"


class SnapshotError(Exception):
    pass


class KeyMismatchError(SnapshotError):
    pass


@dataclass(frozen=True, slots=True)
class SnapshotFinding:
    source: str
    credential_type: str
    risk: Risk
    path: str
    fingerprint: str

    def to_json(self) -> dict[str, str]:
        return {
            "source": self.source,
            "credential_type": self.credential_type,
            "risk": self.risk.value,
            "path": self.path,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True, slots=True)
class Snapshot:
    id: str
    created_at: datetime
    version: str
    score: int
    grade: str
    findings: tuple[SnapshotFinding, ...]
    key_id: str

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "id": self.id,
            "created_at": self.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "honeyjar_version": self.version,
            "score": self.score,
            "grade": self.grade,
            "key_id": self.key_id,
            "findings": [f.to_json() for f in self.findings],
        }

    @classmethod
    def from_json(cls, data: Any) -> Snapshot:
        """Parse and validate. Raises SnapshotError on anything unexpected."""
        try:
            version = data["schema_version"]
            if version == 1:
                raise SnapshotError(
                    "schema_version 1 uses unkeyed fingerprints that cannot be compared; "
                    "save a new snapshot"
                )
            if version != SCHEMA_VERSION:
                raise SnapshotError(f"unsupported schema_version {version!r}")
            findings = tuple(
                SnapshotFinding(
                    source=str(f["source"]),
                    credential_type=str(f["credential_type"]),
                    risk=Risk(f["risk"]),
                    path=str(f["path"]),
                    fingerprint=str(f["fingerprint"]),
                )
                for f in data["findings"]
            )
            created = datetime.strptime(data["created_at"], "%Y-%m-%dT%H:%M:%SZ")
            return cls(
                id=str(data["id"]),
                created_at=created.replace(tzinfo=UTC),
                version=str(data["honeyjar_version"]),
                score=int(data["score"]),
                grade=str(data["grade"]),
                findings=findings,
                key_id=str(data["key_id"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SnapshotError(f"invalid snapshot ({type(exc).__name__})") from None


def snapshot_dir(home: Path) -> Path:
    return home / SNAPSHOT_DIR


def from_result(result: ScanResult, now: datetime) -> Snapshot:
    score = compute_score((f.source, f.risk) for f in result.findings)
    view = result.view
    findings = tuple(
        SnapshotFinding(f.source, f.credential_type, f.risk, view.show(f.path), f.fingerprint)
        for f in result.findings
    )
    return Snapshot(
        id=now.strftime(_ID_FORMAT),
        created_at=now.replace(microsecond=0),
        version=__version__,
        score=score.value,
        grade=score.grade,
        findings=findings,
        key_id=result.key_id,
    )


def save(result: ScanResult, *, now: datetime | None = None) -> tuple[Snapshot, Path]:
    """Write a snapshot of ``result`` under the scanned home. Never overwrites one."""
    now = (now or datetime.now(UTC)).astimezone(UTC)
    directory = ensure_private_dir(snapshot_dir(result.home), result.home)
    base = from_result(result, now)
    for attempt in range(1, 100):
        snapshot_id = base.id if attempt == 1 else f"{base.id}-{attempt}"
        snapshot = replace(base, id=snapshot_id)
        path = directory / f"{snapshot_id}.json"
        try:
            write_private(path, json.dumps(snapshot.to_json(), indent=2) + "\n", exclusive=True)
        except FileExistsError:
            continue
        return snapshot, path
    raise SnapshotError("too many snapshots with the same timestamp")


def load_all(home: Path) -> tuple[list[Snapshot], list[str]]:
    """All readable snapshots, oldest first, plus warnings about skipped files."""
    directory = snapshot_dir(home)
    if not directory.is_dir() or directory.is_symlink():
        return [], []
    snapshots: list[Snapshot] = []
    warnings: list[str] = []
    for path in sorted(directory.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            warnings.append(f"{path.name}: skipped (not a regular file)")
            continue
        try:
            if path.stat().st_size > MAX_SNAPSHOT_BYTES:
                raise SnapshotError("file too large")
            snapshots.append(Snapshot.from_json(json.loads(path.read_text(encoding="utf-8"))))
        except SnapshotError as exc:
            warnings.append(f"{path.name}: skipped ({exc})")
        except (OSError, ValueError) as exc:
            warnings.append(f"{path.name}: skipped ({type(exc).__name__})")
    snapshots.sort(key=lambda s: (s.created_at, s.id))
    return snapshots, warnings


def find(snapshots: Sequence[Snapshot], ref: str) -> Snapshot:
    """The snapshot whose ID is ``ref`` or uniquely starts with it."""
    exact = [s for s in snapshots if s.id == ref]
    if exact:
        return exact[0]
    matches = [s for s in snapshots if s.id.startswith(ref)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise SnapshotError(f"no snapshot matches {ref!r}")
    raise SnapshotError(f"{ref!r} matches {len(matches)} snapshots; use more of the ID")
