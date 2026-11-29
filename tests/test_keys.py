"""Per-machine fingerprint key."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from honeyjar.cli import app
from honeyjar.detectors.base import ScanContext
from honeyjar.keys import (
    KEY_BYTES,
    FingerprintKeyError,
    key_id,
    key_path,
    load_or_create_key,
)
from honeyjar.redact import fingerprint
from honeyjar.scanner import run_scan
from honeyjar.snapshots import save, snapshot_dir

runner = CliRunner()
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
SECRET = "FAKE-key-test-secret-0001"


def _cli(*args: str) -> Result:
    return runner.invoke(app, list(args), env={"COLUMNS": "200"})


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


@posix_only
def test_key_created_owner_only_and_stable(tmp_path: Path) -> None:
    key, created = load_or_create_key(tmp_path)
    assert created
    assert len(key) == KEY_BYTES
    path = key_path(tmp_path)
    assert _mode(path) == 0o600
    assert _mode(path.parent) == 0o700
    again, created_again = load_or_create_key(tmp_path)
    assert (again, created_again) == (key, False)


def test_keys_differ_between_homes(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    key_a, _ = load_or_create_key(tmp_path / "a")
    key_b, _ = load_or_create_key(tmp_path / "b")
    assert key_a != key_b
    assert fingerprint(SECRET, key=key_a) != fingerprint(SECRET, key=key_b)
    assert fingerprint(SECRET, key=key_a).startswith("hmac-sha256:")


def test_refuses_symlinked_folder(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    (home / ".honeyjar").symlink_to(elsewhere)
    with pytest.raises(FingerprintKeyError, match="symlink"):
        load_or_create_key(home)
    assert list(elsewhere.iterdir()) == []


@posix_only
def test_refuses_symlinked_key_file(tmp_path: Path) -> None:
    outside = tmp_path / "outside-key"
    outside.write_text("0" * 64 + "\n")
    home = tmp_path / "home"
    (home / ".honeyjar").mkdir(parents=True)
    key_path(home).symlink_to(outside)
    with pytest.raises(FingerprintKeyError, match="not a symlink"):
        load_or_create_key(home)


def test_refuses_key_directory(tmp_path: Path) -> None:
    key_path(tmp_path).mkdir(parents=True)
    with pytest.raises(FingerprintKeyError):
        load_or_create_key(tmp_path)


def test_malformed_key_is_reported_without_content(tmp_path: Path) -> None:
    key_path(tmp_path).parent.mkdir()
    key_path(tmp_path).write_text("not-a-key-FAKE-content\n")
    with pytest.raises(FingerprintKeyError, match="malformed") as info:
        load_or_create_key(tmp_path)
    assert "FAKE" not in str(info.value)


@posix_only
def test_loose_key_permissions_are_tightened(tmp_path: Path) -> None:
    key_path(tmp_path).parent.mkdir()
    key_path(tmp_path).write_text("ab" * 32 + "\n")
    key_path(tmp_path).chmod(0o644)
    key, created = load_or_create_key(tmp_path)
    assert (key, created) == (bytes.fromhex("ab" * 32), False)
    assert _mode(key_path(tmp_path)) == 0o600


def test_create_failure_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> None:
        raise PermissionError

    monkeypatch.setattr("honeyjar.keys.write_private", boom)
    with pytest.raises(FingerprintKeyError, match="cannot create"):
        load_or_create_key(tmp_path)


def test_key_id_is_stable_and_not_the_key() -> None:
    key = bytes(range(32))
    assert key_id(key) == key_id(key)
    assert len(key_id(key)) == 12
    assert key_id(key) not in key.hex()
    assert key_id(key) != key_id(bytes(32))


def test_scan_fingerprints_use_the_home_key(fake_home: Path) -> None:
    result = run_scan(ScanContext.create(fake_home))
    key, _ = load_or_create_key(fake_home)
    assert result.findings
    for finding in result.findings:
        assert finding.fingerprint.startswith("hmac-sha256:")
    assert result.findings[0].fingerprint == fingerprint("FAKE-npm-token-honeyjar-0001", key=key)
    assert result.key_id == key_id(key)


def test_cli_announces_new_key_once(fake_home: Path) -> None:
    first = _cli("scan", "--home", str(fake_home))
    assert "Created fingerprint key ~/.honeyjar/key" in first.stderr
    second = _cli("scan", "--home", str(fake_home))
    assert "Created fingerprint key" not in second.stderr


def test_cli_key_error_exits_2(fake_home: Path) -> None:
    key_path(fake_home).parent.mkdir()
    key_path(fake_home).write_text("garbage\n")
    for args in (["scan"], ["report"]):
        result = _cli(*args, "--home", str(fake_home))
        assert result.exit_code == 2
        assert "fingerprint key" in result.stderr
        assert "garbage" not in result.output


def test_key_never_appears_in_any_output(fake_home: Path, tmp_path: Path) -> None:
    outputs = [
        _cli("scan", "--home", str(fake_home), "--save").output,
        _cli("scan", "--home", str(fake_home), "--json", "--save").output,
        _cli("report", "--home", str(fake_home)).output,
        _cli("report", "--home", str(fake_home), "--format", "markdown").output,
        _cli("report", "--home", str(fake_home), "--list").output,
    ]
    html = tmp_path / "r.html"
    outputs.append(_cli("report", "--home", str(fake_home), "--html", str(html)).output)
    outputs.append(html.read_text())
    outputs += [p.read_text() for p in snapshot_dir(fake_home).glob("*.json")]
    key_hex = key_path(fake_home).read_text().strip()
    key = bytes.fromhex(key_hex)
    for text in outputs:
        assert key_hex not in text
        assert key_hex.upper() not in text
        assert key_hex[:16] not in text
        assert key.decode("latin-1") not in text


def test_snapshots_record_key_id_and_mismatch_is_handled(fake_home: Path) -> None:
    save(run_scan(ScanContext.create(fake_home)), now=datetime(2026, 11, 29, 12, tzinfo=UTC))
    # A new key (for example after deleting the old one) makes fingerprints incomparable.
    key_path(fake_home).unlink()
    save(run_scan(ScanContext.create(fake_home)), now=datetime(2026, 11, 29, 13, tzinfo=UTC))
    auto = _cli("report", "--home", str(fake_home), "--format", "markdown")
    assert auto.exit_code == 0
    assert "## Changes" not in auto.stdout
    assert "different fingerprint keys" in auto.stdout
    forced = _cli("report", "--home", str(fake_home), "--compare")
    assert forced.exit_code == 2
    assert "different fingerprint keys" in forced.stderr
