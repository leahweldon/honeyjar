from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from honeyjar import __version__
from honeyjar.detectors.base import ScanContext
from honeyjar.diff import compare
from honeyjar.files import UnsafePathError, ensure_private_dir, write_private
from honeyjar.models import Risk
from honeyjar.scanner import run_scan
from honeyjar.snapshots import (
    KeyMismatchError,
    Snapshot,
    SnapshotError,
    SnapshotFinding,
    find,
    load_all,
    save,
    snapshot_dir,
)
from tests.conftest import PlantedSecret

T0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 11, 29, 13, 30, 15, 123456, tzinfo=UTC)

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


# --- private files -----------------------------------------------------------


@posix_only
def test_write_private_sets_0600_even_when_replacing(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    target.write_text("old")
    target.chmod(0o644)
    write_private(target, "new")
    assert target.read_text() == "new"
    assert _mode(target) == 0o600


def test_write_private_exclusive(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    write_private(target, "a", exclusive=True)
    with pytest.raises(FileExistsError):
        write_private(target, "b", exclusive=True)
    assert target.read_text() == "a"


@posix_only
def test_write_private_refuses_symlink(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    link = tmp_path / "link.txt"
    link.symlink_to(victim)
    with pytest.raises(OSError):  # noqa: PT011 - ELOOP has no dedicated subclass
        write_private(link, "overwritten")
    assert victim.read_text() == "keep"


@posix_only
def test_ensure_private_dir(tmp_path: Path) -> None:
    (tmp_path / ".honeyjar").mkdir(mode=0o755)
    path = ensure_private_dir(tmp_path / ".honeyjar/snapshots", tmp_path)
    assert path.is_dir()
    assert _mode(tmp_path / ".honeyjar") == _mode(path) == 0o700


def test_ensure_private_dir_refuses_symlink_and_files(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "home").mkdir()
    (tmp_path / "home/.honeyjar").symlink_to(elsewhere)
    with pytest.raises(UnsafePathError, match="symlink"):
        ensure_private_dir(tmp_path / "home/.honeyjar/snapshots", tmp_path / "home")
    assert list(elsewhere.iterdir()) == []
    (tmp_path / "file").write_text("x")
    with pytest.raises(UnsafePathError, match="not a directory"):
        ensure_private_dir(tmp_path / "file/sub", tmp_path)


# --- snapshots ---------------------------------------------------------------


def _ctx(home: Path) -> ScanContext:
    return ScanContext.create(home, real_home=home.parent)


@posix_only
def test_snapshot_round_trip(fake_home: Path, planted_secrets: list[PlantedSecret]) -> None:
    result = run_scan(_ctx(fake_home))
    snapshot, path = save(result, now=T1)
    assert path == snapshot_dir(fake_home) / "20261129T133015Z.json"
    assert _mode(path) == 0o600
    assert _mode(path.parent) == _mode(path.parent.parent) == 0o700
    assert snapshot.id == "20261129T133015Z"
    assert snapshot.created_at == T1.replace(microsecond=0)
    assert snapshot.version == __version__
    assert (snapshot.score, snapshot.grade) == (12, "F")
    [loaded], warnings = load_all(fake_home)
    assert warnings == []
    assert loaded == snapshot
    assert len(loaded.findings) == len(planted_secrets)


def test_snapshot_holds_metadata_only(
    fake_home: Path, planted_secrets: list[PlantedSecret]
) -> None:
    _, path = save(run_scan(_ctx(fake_home)), now=T1)
    text = path.read_text()
    data = json.loads(text)
    assert set(data) == {
        "schema_version", "id", "created_at", "honeyjar_version", "score", "grade", "key_id",
        "findings",
    }  # fmt: skip
    for finding in data["findings"]:
        assert set(finding) == {"source", "credential_type", "risk", "path", "fingerprint"}
        assert finding["path"].startswith("~/")
    assert "FAKE" not in text
    assert "…" not in text
    assert "\\u2026" not in text
    assert str(fake_home) not in text
    for secret in planted_secrets:
        assert secret.value not in text


def test_same_second_saves_get_distinct_ids(fake_home: Path) -> None:
    result = run_scan(_ctx(fake_home))
    ids = [save(result, now=T0)[0].id for _ in range(3)]
    assert ids == ["20261129T120000Z", "20261129T120000Z-2", "20261129T120000Z-3"]
    assert [s.id for s in load_all(fake_home)[0]] == ids


def test_save_gives_up_after_many_collisions(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def always_exists(*_args: object, **_kwargs: object) -> None:
        raise FileExistsError

    monkeypatch.setattr("honeyjar.snapshots.write_private", always_exists)
    with pytest.raises(SnapshotError, match="too many"):
        save(run_scan(_ctx(fake_home)), now=T0)


def test_save_uses_current_time_by_default(tmp_path: Path) -> None:
    before = datetime.now(UTC).replace(microsecond=0)
    snapshot, _ = save(run_scan(_ctx(tmp_path)))
    assert before <= snapshot.created_at <= datetime.now(UTC)
    assert (snapshot.score, snapshot.findings) == (100, ())


def test_load_all_orders_and_skips_bad_files(tmp_path: Path) -> None:
    result = run_scan(_ctx(tmp_path))
    late, _ = save(result, now=T1)
    early, _ = save(result, now=T0)
    directory = snapshot_dir(tmp_path)
    (directory / "broken.json").write_text("{not json")
    (directory / "wrong.json").write_text('{"schema_version": 99}')
    (directory / "partial.json").write_text('{"schema_version": 2, "id": "x"}')
    (directory / "old.json").write_text('{"schema_version": 1, "id": "y"}')
    (directory / "dir.json").mkdir()
    (directory / "notes.txt").write_text("ignored")
    snapshots, warnings = load_all(tmp_path)
    assert [s.id for s in snapshots] == [early.id, late.id]
    assert sorted(warnings) == [
        "broken.json: skipped (JSONDecodeError)",
        "dir.json: skipped (not a regular file)",
        "old.json: skipped (schema_version 1 uses unkeyed fingerprints that cannot be "
        "compared; save a new snapshot)",
        "partial.json: skipped (invalid snapshot (KeyError))",
        "wrong.json: skipped (unsupported schema_version 99)",
    ]


def test_load_all_skips_oversized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    save(run_scan(_ctx(tmp_path)), now=T0)
    monkeypatch.setattr("honeyjar.snapshots.MAX_SNAPSHOT_BYTES", 10)
    snapshots, warnings = load_all(tmp_path)
    assert snapshots == []
    assert warnings == ["20261129T120000Z.json: skipped (file too large)"]


def test_load_all_without_snapshots(tmp_path: Path) -> None:
    assert load_all(tmp_path) == ([], [])


def test_find_by_id_and_prefix() -> None:
    snaps = [_snap("20261128T090000Z", []), _snap("20261129T120000Z", []),
             _snap("20261129T120000Z-2", [])]  # fmt: skip
    assert find(snaps, "20261128").id == "20261128T090000Z"
    assert find(snaps, "20261129T120000Z").id == "20261129T120000Z"
    with pytest.raises(SnapshotError, match="matches 2"):
        find(snaps, "20261129")
    with pytest.raises(SnapshotError, match="no snapshot"):
        find(snaps, "2025")


# --- diff --------------------------------------------------------------------


def _f(fp: str, risk: Risk, path: str = "~/.npmrc", source: str = "npm") -> SnapshotFinding:
    return SnapshotFinding(source, "npm auth token", risk, path, fp)


def _snap(
    snapshot_id: str, findings: list[SnapshotFinding], score: int = 50, key_id: str = "k1"
) -> Snapshot:
    return Snapshot(snapshot_id, T0, __version__, score, "F", tuple(findings), key_id)


def test_diff_refuses_different_keys() -> None:
    with pytest.raises(KeyMismatchError, match="different fingerprint keys"):
        compare(_snap("a", []), _snap("b", [], key_id="k2"))


def test_diff_categories() -> None:
    before = _snap(
        "a",
        [_f("fixed1", Risk.HIGH), _f("same", Risk.LOW), _f("up", Risk.HIGH),
         _f("down", Risk.CRITICAL)],
        score=40,
    )  # fmt: skip
    after = _snap(
        "b",
        [_f("same", Risk.LOW), _f("up", Risk.CRITICAL), _f("down", Risk.MEDIUM),
         _f("new1", Risk.MEDIUM, "~/.env", "dotenv")],
        score=55,
    )  # fmt: skip
    diff = compare(before, after)
    assert [c.fingerprint for c in diff.fixed] == ["fixed1"]
    assert [c.fingerprint for c in diff.new] == ["new1"]
    assert [(c.fingerprint, c.before, c.after) for c in diff.risk_changed] == [
        ("up", Risk.HIGH, Risk.CRITICAL),
        ("down", Risk.CRITICAL, Risk.MEDIUM),
    ]
    assert [c.fingerprint for c in diff.unchanged] == ["same"]
    assert diff.fixed[0].after is None
    assert diff.fixed[0].risk is Risk.HIGH
    assert diff.new[0].before is None
    assert diff.score_change == 15


def test_diff_same_secret_in_several_files_counts_once() -> None:
    before = _snap("a", [_f("fp", Risk.HIGH, "~/.npmrc"), _f("fp", Risk.MEDIUM, "~/.env")])
    after = _snap("b", [_f("fp", Risk.HIGH, "~/.env")])
    diff = compare(before, after)
    assert diff.unchanged[0].paths == ("~/.env",)
    assert (diff.fixed, diff.new, diff.risk_changed) == ((), (), ())


def test_diff_moved_secret_is_unchanged() -> None:
    diff = compare(
        _snap("a", [_f("fp", Risk.HIGH, "~/a")]), _snap("b", [_f("fp", Risk.HIGH, "~/b")])
    )
    assert [c.paths for c in diff.unchanged] == [("~/b",)]


def test_diff_identical_and_empty() -> None:
    same = _snap("a", [_f("fp", Risk.LOW)])
    diff = compare(same, same)
    assert len(diff.unchanged) == 1
    empty = compare(_snap("a", []), _snap("b", []))
    assert (empty.fixed, empty.new, empty.risk_changed, empty.unchanged) == ((), (), (), ())


def test_diff_from_real_scans(fake_home: Path) -> None:
    before, _ = save(run_scan(_ctx(fake_home)), now=T0)
    (fake_home / ".npmrc").unlink()
    (fake_home / ".netrc").chmod(0o644)
    (fake_home / "projects/webapp/.env").write_text("NEW_API_TOKEN=FAKE-diff-new-0001\n")
    after, _ = save(run_scan(_ctx(fake_home)), now=T1)
    diff = compare(before, after)
    assert [(c.credential_type, c.paths) for c in diff.fixed] == [
        ("npm auth token", ("~/.npmrc",)),
        ("anthropic api key", ("~/projects/webapp/.env",)),
        ("database password", ("~/projects/webapp/.env",)),
        ("stripe secret key", ("~/projects/webapp/.env",)),
    ]
    assert [(c.credential_type, c.risk) for c in diff.new] == [("generic secret", Risk.MEDIUM)]
    assert [(c.paths, c.before, c.after) for c in diff.risk_changed] == [
        (("~/.netrc",), Risk.HIGH, Risk.CRITICAL)
    ]
    assert len(diff.unchanged) == 33 - 4 - 1
    assert diff.score_change == after.score - before.score
