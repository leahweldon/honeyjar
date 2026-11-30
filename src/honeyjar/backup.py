"""Encrypted backups of files changed by ``honeyjar harden``.

Each apply is a *run* stored in ``<home>/.honeyjar/backups/<run-id>/``:

- ``manifest.json``: metadata only. Per changed path: the action, original
  and applied permissions, keyed hashes of the original and new content,
  and the state of the change.
- ``files/<n>.bin``: the original content, encrypted with AES-256-GCM. The
  run's data key is random, kept in the OS keychain and never written to
  disk. The ciphertext is bound to the run, entry and path.

Entries are recorded as ``pending`` before a file is touched and marked
``applied`` afterwards, so an interrupted run can still be undone.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from honeyjar import __version__
from honeyjar.files import atomic_write, ensure_private_dir, write_private
from honeyjar.keychain import KeychainError, SecretStore

BACKUP_DIR = Path(".honeyjar/backups")
MANIFEST = "manifest.json"
SCHEMA_VERSION = 1
RETENTION_DAYS = 30
MAGIC = b"HJB1"
_NONCE_BYTES = 12
_ID_FORMAT = "%Y%m%dT%H%M%SZ"
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class BackupError(Exception):
    pass


def content_hash(data: bytes, key: bytes) -> str:
    """Keyed hash of file content, so manifests cannot be used to guess contents."""
    digest = hmac.new(key, b"honeyjar-file-v1:" + data, hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


@dataclass
class Entry:
    index: int
    path: str  # relative to home, POSIX separators
    kind: str
    change: str
    original_mode: int
    applied_mode: int
    original_hash: str | None = None  # None for folders and permission-only changes
    applied_hash: str | None = None
    backup: str | None = None  # file name under files/
    state: str = "pending"  # pending -> applied -> restored
    created: bool = False  # honeyjar created the file; undo deletes it
    created_dirs: list[str] = field(default_factory=list)  # folders created for it, outermost first
    deleted: bool = False  # honeyjar deleted the file; undo recreates it from the backup
    vault_items: list[str] = field(default_factory=list)  # vault items created; undo removes them
    helper: str | None = None  # git credential helper that received helper_erase entries
    helper_erase: list[dict[str, str]] = field(default_factory=list)  # no passwords


@dataclass
class Run:
    id: str
    created_at: datetime
    directory: Path
    version: str = __version__
    key_store: str | None = None
    status: str = "applied"
    undone_at: datetime | None = None
    entries: list[Entry] = field(default_factory=list)

    @property
    def manifest_path(self) -> Path:
        return self.directory / MANIFEST

    @property
    def needs_key(self) -> bool:
        return any(e.backup for e in self.entries)

    def is_older_than(self, days: int, now: datetime) -> bool:
        return now - self.created_at > timedelta(days=days)

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "id": self.id,
            "created_at": self.created_at.strftime(_TIME_FORMAT),
            "honeyjar_version": self.version,
            "key_store": self.key_store,
            "status": self.status,
            "undone_at": self.undone_at.strftime(_TIME_FORMAT) if self.undone_at else None,
            "entries": [asdict(e) for e in self.entries],
        }

    def save(self) -> None:
        text = json.dumps(self.to_json(), indent=2) + "\n"
        if self.manifest_path.exists():
            atomic_write(self.manifest_path, text.encode(), mode=0o600)
        else:
            write_private(self.manifest_path, text, exclusive=True)

    @classmethod
    def load(cls, directory: Path) -> Run:
        try:
            data = json.loads((directory / MANIFEST).read_text(encoding="utf-8"))
            if data["schema_version"] != SCHEMA_VERSION:
                raise BackupError(f"unsupported schema_version {data['schema_version']!r}")
            undone = data.get("undone_at")
            return cls(
                id=str(data["id"]),
                created_at=_parse_time(data["created_at"]),
                directory=directory,
                version=str(data["honeyjar_version"]),
                key_store=data.get("key_store"),
                status=str(data["status"]),
                undone_at=_parse_time(undone) if undone else None,
                entries=[Entry(**e) for e in data["entries"]],
            )
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise BackupError(f"unreadable manifest ({type(exc).__name__})") from None


def _parse_time(text: str) -> datetime:
    return datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=UTC)


def backup_dir(home: Path) -> Path:
    return home / BACKUP_DIR


class Backups:
    """Creates runs, stores encrypted originals and restores them."""

    def __init__(self, home: Path, fingerprint_key: bytes, store: SecretStore | None) -> None:
        self.home = home
        self.fingerprint_key = fingerprint_key
        self.store = store
        self._data_keys: dict[str, bytes] = {}

    def hash(self, data: bytes) -> str:
        return content_hash(data, self.fingerprint_key)

    def start_run(self, now: datetime | None = None) -> Run:
        now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
        root = ensure_private_dir(backup_dir(self.home), self.home)
        base = now.strftime(_ID_FORMAT)
        for attempt in range(1, 100):
            run_id = base if attempt == 1 else f"{base}-{attempt}"
            directory = root / run_id
            try:
                directory.mkdir(mode=0o700)
            except FileExistsError:
                continue
            (directory / "files").mkdir(mode=0o700)
            run = Run(id=run_id, created_at=now, directory=directory)
            run.save()
            return run
        raise BackupError("too many runs with the same timestamp")

    def _data_key(self, run: Run, *, create: bool) -> bytes:
        if run.id in self._data_keys:
            return self._data_keys[run.id]
        if self.store is None:
            raise BackupError("no OS keychain is available for the backup key")
        try:
            if create:
                key = AESGCM.generate_key(bit_length=256)
                self.store.put(run.id, key)
                if self.store.get(run.id) != key:
                    raise BackupError("the keychain did not return the stored backup key")
                run.key_store = self.store.kind
                run.save()
            else:
                if run.key_store and run.key_store != self.store.kind:
                    raise BackupError(
                        f"run {run.id} keeps its key in {run.key_store}, not {self.store.kind}"
                    )
                key = self.store.get(run.id)
        except KeychainError as exc:
            raise BackupError(str(exc)) from None
        self._data_keys[run.id] = key
        return key

    @staticmethod
    def _aad(run: Run, entry: Entry) -> bytes:
        return f"honeyjar-backup-v1:{run.id}:{entry.index}:{entry.path}".encode()

    def store_original(self, run: Run, entry: Entry, data: bytes) -> None:
        """Encrypt ``data`` into the run and point ``entry`` at it."""
        key = self._data_key(run, create=run.key_store is None)
        nonce = os.urandom(_NONCE_BYTES)
        blob = MAGIC + nonce + AESGCM(key).encrypt(nonce, data, self._aad(run, entry))
        name = f"{entry.index}.bin"
        target = run.directory / "files" / name
        fd = os.open(
            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600
        )
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        entry.backup = name

    def read_original(self, run: Run, entry: Entry) -> bytes:
        """Decrypt an entry's original content and check it against the manifest."""
        if entry.backup is None:
            raise BackupError(f"no content backup for {entry.path}")
        blob = (run.directory / "files" / entry.backup).read_bytes()
        if not blob.startswith(MAGIC):
            raise BackupError(f"backup for {entry.path} is not a honeyjar backup")
        nonce = blob[len(MAGIC) : len(MAGIC) + _NONCE_BYTES]
        key = self._data_key(run, create=False)
        try:
            data = AESGCM(key).decrypt(
                nonce, blob[len(MAGIC) + _NONCE_BYTES :], self._aad(run, entry)
            )
        except InvalidTag:
            raise BackupError(f"backup for {entry.path} failed authentication") from None
        if self.hash(data) != entry.original_hash:
            raise BackupError(f"backup for {entry.path} does not match its recorded hash")
        return data


def list_runs(home: Path) -> tuple[list[Run], list[str]]:
    """All runs, oldest first, plus warnings for unreadable ones."""
    root = backup_dir(home)
    if not root.is_dir() or root.is_symlink():
        return [], []
    runs: list[Run] = []
    warnings: list[str] = []
    for directory in sorted(root.iterdir()):
        if directory.is_symlink() or not directory.is_dir():
            continue
        try:
            runs.append(Run.load(directory))
        except BackupError as exc:
            warnings.append(f"{directory.name}: skipped ({exc})")
    runs.sort(key=lambda r: (r.created_at, r.id))
    return runs, warnings


def delete_run(run: Run, store: SecretStore | None) -> None:
    """Remove a run's files and its key from the keychain."""
    if run.key_store and store is not None and store.kind == run.key_store:
        try:
            store.delete(run.id)
        except KeychainError as exc:
            raise BackupError(str(exc)) from None
    shutil.rmtree(run.directory)
