"""The decoy registry: what was planted where, without the values.

``<home>/.honeyjar/tripwire/registry.json`` (mode 0600) lists each decoy's
stable ID, file, keyed fingerprints of its values and the backup run that
planted it. Scans read it to skip decoys, so honeyjar never trips its own
wires.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from honeyjar.files import atomic_write, ensure_private_dir, write_private

TRIPWIRE_DIR = Path(".honeyjar/tripwire")
REGISTRY = TRIPWIRE_DIR / "registry.json"
SCHEMA_VERSION = 1
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class RegistryError(Exception):
    pass


@dataclass
class Decoy:
    id: str  # stable, e.g. "file:~/.config/release-bot/token"
    kind: str  # aws-profile | npm-scope | token-file | dotenv | canary-aws
    path: str  # relative to home
    whole_file: bool  # the file is the decoy (watched) or holds one among real entries
    fingerprints: list[str]
    planted_at: str
    run_id: str
    entry: int  # index of its entry in the backup run
    detail: str = ""  # profile name, scope and host: never a value
    size: int | None = None  # whole files: size and mtime when planted
    mtime_ns: int | None = None
    armed_atime_ns: int | None = None  # access time set by the last arm
    state: str = "active"  # active | removing

    @property
    def watched(self) -> bool:
        return self.whole_file

    def file(self, home: Path) -> Path:
        return home / self.path


@dataclass
class Registry:
    home: Path
    decoys: list[Decoy] = field(default_factory=list)

    @property
    def path(self) -> Path:
        return self.home / REGISTRY

    @classmethod
    def load(cls, home: Path) -> Registry:
        path = home / REGISTRY
        if not os.path.lexists(path):
            return cls(home)
        if path.is_symlink():
            raise RegistryError(f"{REGISTRY} is a symlink")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data["schema_version"] != SCHEMA_VERSION:
                raise RegistryError(f"unsupported schema_version {data['schema_version']!r}")
            return cls(home, [Decoy(**d) for d in data["decoys"]])
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise RegistryError(f"{REGISTRY} is unreadable ({type(exc).__name__})") from None

    def save(self) -> None:
        ensure_private_dir(self.path.parent, self.home)
        text = json.dumps(
            {"schema_version": SCHEMA_VERSION, "decoys": [asdict(d) for d in self.decoys]},
            indent=2,
        )
        if self.path.exists():
            atomic_write(self.path, (text + "\n").encode(), mode=0o600)
        else:
            write_private(self.path, text + "\n", exclusive=True)

    def active(self) -> list[Decoy]:
        return [d for d in self.decoys if d.state == "active"]

    def get(self, decoy_id: str) -> Decoy | None:
        return next((d for d in self.decoys if d.id == decoy_id), None)


def now_text(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC)).astimezone(UTC).strftime(TIME_FORMAT)


@dataclass(frozen=True, slots=True)
class DecoyIndex:
    """What scans skip: whole decoy files by path, embedded decoys by fingerprint."""

    paths: frozenset[Path] = frozenset()
    fingerprints: frozenset[str] = frozenset()


NO_DECOYS = DecoyIndex()


def decoy_index(home: Path) -> DecoyIndex:
    """The registry's decoys (including ones being removed). Empty if unreadable."""
    try:
        registry = Registry.load(home)
    except RegistryError:
        return NO_DECOYS
    paths = frozenset(os.path.realpath(d.file(home)) for d in registry.decoys if d.whole_file)
    return DecoyIndex(
        paths=frozenset(Path(p) for p in paths),
        fingerprints=frozenset(fp for d in registry.decoys for fp in d.fingerprints),
    )
