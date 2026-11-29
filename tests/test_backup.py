from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import override

import pytest

from honeyjar.backup import (
    MAGIC,
    BackupError,
    Backups,
    Entry,
    Run,
    backup_dir,
    content_hash,
    delete_run,
    list_runs,
)
from honeyjar.keychain import KeychainError, MemoryStore

FP_KEY = bytes(32)
T0 = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
ORIGINAL = b"//registry.npmjs.org/:_authToken=FAKE-backup-token-0001\n"
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


def _entry(backups: Backups, index: int = 0, path: str = ".npmrc") -> Entry:
    return Entry(
        index=index,
        path=path,
        kind="settings",
        change="set ignore-scripts=true",
        original_mode=0o600,
        applied_mode=0o600,
        original_hash=backups.hash(ORIGINAL),
    )


def _backups(tmp_path: Path, store: MemoryStore | None = None) -> Backups:
    return Backups(tmp_path, FP_KEY, store if store is not None else MemoryStore())


@posix_only
def test_run_layout_and_permissions(tmp_path: Path) -> None:
    run = _backups(tmp_path).start_run(T0)
    assert run.id == "20261129T120000Z"
    assert run.directory == backup_dir(tmp_path) / run.id
    for path in (
        tmp_path / ".honeyjar",
        backup_dir(tmp_path),
        run.directory,
        run.directory / "files",
    ):
        assert path.stat().st_mode & 0o777 == 0o700
    assert run.manifest_path.stat().st_mode & 0o777 == 0o600


def test_round_trip_and_no_plaintext(tmp_path: Path) -> None:
    store = MemoryStore()
    backups = _backups(tmp_path, store)
    run = backups.start_run(T0)
    entry = _entry(backups)
    run.entries.append(entry)
    backups.store_original(run, entry, ORIGINAL)
    run.save()
    blob = (run.directory / "files" / "0.bin").read_bytes()
    assert blob.startswith(MAGIC)
    assert b"FAKE" not in blob
    assert ORIGINAL not in blob
    data_key = store.items[run.id]
    for path in tmp_path.rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            assert b"FAKE-backup-token" not in content
            assert data_key not in content
            assert data_key.hex().encode() not in content
    # A fresh Backups (new process) reads the key back from the keychain.
    restored = Backups(tmp_path, FP_KEY, store).read_original(Run.load(run.directory), entry)
    assert restored == ORIGINAL
    assert run.key_store == "memory"


def test_manifest_round_trip(tmp_path: Path) -> None:
    backups = _backups(tmp_path)
    run = backups.start_run(T0)
    run.entries.append(_entry(backups))
    run.undone_at = T0
    run.save()
    loaded = Run.load(run.directory)
    assert loaded.entries == run.entries
    assert (loaded.id, loaded.created_at, loaded.undone_at) == (run.id, T0, T0)
    assert "FAKE" not in run.manifest_path.read_text()


def test_tampered_backup_is_rejected(tmp_path: Path) -> None:
    backups = _backups(tmp_path)
    run = backups.start_run(T0)
    entry = _entry(backups)
    backups.store_original(run, entry, ORIGINAL)
    target = run.directory / "files" / "0.bin"
    blob = bytearray(target.read_bytes())
    blob[-1] ^= 0x01
    target.write_bytes(bytes(blob))
    with pytest.raises(BackupError, match="failed authentication"):
        backups.read_original(run, entry)


def test_backup_bound_to_its_path(tmp_path: Path) -> None:
    backups = _backups(tmp_path)
    run = backups.start_run(T0)
    first, second = _entry(backups, 0, ".npmrc"), _entry(backups, 1, ".netrc")
    backups.store_original(run, first, ORIGINAL)
    backups.store_original(run, second, ORIGINAL)
    second.backup = first.backup  # swap ciphertexts
    with pytest.raises(BackupError, match="failed authentication"):
        backups.read_original(run, second)


def test_hash_mismatch_and_bad_magic(tmp_path: Path) -> None:
    backups = _backups(tmp_path)
    run = backups.start_run(T0)
    entry = _entry(backups)
    backups.store_original(run, entry, ORIGINAL)
    entry.original_hash = backups.hash(b"something else")
    with pytest.raises(BackupError, match="recorded hash"):
        backups.read_original(run, entry)
    (run.directory / "files" / "0.bin").write_bytes(b"plain text")
    with pytest.raises(BackupError, match="not a honeyjar backup"):
        backups.read_original(run, entry)
    entry.backup = None
    with pytest.raises(BackupError, match="no content backup"):
        backups.read_original(run, entry)


def test_no_keychain_means_no_backup(tmp_path: Path) -> None:
    backups = Backups(tmp_path, FP_KEY, None)
    run = backups.start_run(T0)
    with pytest.raises(BackupError, match="no OS keychain"):
        backups.store_original(run, _entry(backups), ORIGINAL)
    assert list((run.directory / "files").iterdir()) == []


def test_keychain_that_loses_the_key_is_detected(tmp_path: Path) -> None:
    class Forgetful(MemoryStore):
        @override
        def put(self, account: str, secret: bytes) -> None:
            pass

    backups = _backups(tmp_path, Forgetful())
    run = backups.start_run(T0)
    with pytest.raises(BackupError, match="no backup key"):
        backups.store_original(run, _entry(backups), ORIGINAL)

    class Garbling(MemoryStore):
        @override
        def get(self, account: str) -> bytes:
            return b"x" * 32

    backups = _backups(tmp_path, Garbling())
    run = backups.start_run(T0)
    with pytest.raises(BackupError, match="did not return"):
        backups.store_original(run, _entry(backups), ORIGINAL)


def test_wrong_store_kind(tmp_path: Path) -> None:
    backups = _backups(tmp_path)
    run = backups.start_run(T0)
    entry = _entry(backups)
    backups.store_original(run, entry, ORIGINAL)
    run.key_store = "macos-keychain"
    with pytest.raises(BackupError, match="keeps its key in macos-keychain"):
        Backups(tmp_path, FP_KEY, MemoryStore()).read_original(run, entry)


def test_run_ids_unique_and_listing(tmp_path: Path) -> None:
    backups = _backups(tmp_path)
    ids = [backups.start_run(T0).id for _ in range(3)]
    later = backups.start_run(T0 + timedelta(hours=1))
    assert ids == ["20261129T120000Z", "20261129T120000Z-2", "20261129T120000Z-3"]
    (backup_dir(tmp_path) / "broken").mkdir()
    (backup_dir(tmp_path) / "stray.txt").write_text("x")
    (backup_dir(tmp_path) / "bad").mkdir()
    (backup_dir(tmp_path) / "bad" / "manifest.json").write_text(json.dumps({"schema_version": 9}))
    runs, warnings = list_runs(tmp_path)
    assert [r.id for r in runs] == [*ids, later.id]
    assert sorted(warnings) == [
        "bad: skipped (unsupported schema_version 9)",
        "broken: skipped (unreadable manifest (FileNotFoundError))",
    ]


def test_too_many_runs(tmp_path: Path) -> None:
    backups = _backups(tmp_path)
    for i in range(1, 100):
        name = "20261129T120000Z" if i == 1 else f"20261129T120000Z-{i}"
        (backup_dir(tmp_path) / name).mkdir(parents=True)
    with pytest.raises(BackupError, match="too many"):
        backups.start_run(T0)


def test_list_runs_without_backups(tmp_path: Path) -> None:
    assert list_runs(tmp_path) == ([], [])


def test_delete_run_removes_files_and_key(tmp_path: Path) -> None:
    store = MemoryStore()
    backups = _backups(tmp_path, store)
    run = backups.start_run(T0)
    backups.store_original(run, _entry(backups), ORIGINAL)
    assert run.id in store.items
    delete_run(run, store)
    assert not run.directory.exists()
    assert run.id not in store.items


def test_delete_run_reports_keychain_failure(tmp_path: Path) -> None:
    class Stuck(MemoryStore):
        @override
        def delete(self, account: str) -> None:
            raise KeychainError("could not delete the key (security exit 1)")

    store = Stuck()
    backups = _backups(tmp_path, store)
    run = backups.start_run(T0)
    backups.store_original(run, _entry(backups), ORIGINAL)
    with pytest.raises(BackupError, match="could not delete"):
        delete_run(run, store)
    assert run.directory.exists()


def test_retention_and_hash() -> None:
    run = Run(id="r", created_at=T0, directory=Path("x"))
    assert run.is_older_than(30, T0 + timedelta(days=31))
    assert not run.is_older_than(30, T0 + timedelta(days=29))
    assert content_hash(b"a", FP_KEY).startswith("hmac-sha256:")
    assert content_hash(b"a", FP_KEY) != content_hash(b"a", bytes([1]) * 32)
