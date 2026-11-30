"""Opt-in integration tests for the real macOS keychain backend.

They create a temporary keychain file with ``security create-keychain`` and
delete it afterwards; the login keychain is never used. Run them with::

    HONEYJAR_KEYCHAIN_TESTS=1 uv run pytest tests/test_keychain_macos.py --no-cov

CI runs them on macos-latest.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from honeyjar import keychain
from honeyjar.cli import app
from honeyjar.keychain import KeychainError, MacKeychain

pytestmark = [
    pytest.mark.real_keychain,
    pytest.mark.skipif(
        not (sys.platform == "darwin" and os.environ.get("HONEYJAR_KEYCHAIN_TESTS") == "1"),
        reason="opt-in: set HONEYJAR_KEYCHAIN_TESTS=1 on macOS",
    ),
]

NOT_FOUND = 44


def _security(argv: list[str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv
        [keychain.SECURITY, *argv],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _search_list() -> list[str]:
    output = _security(["list-keychains", "-d", "user"]).stdout
    return re.findall(r'"([^"]+)"', output)


def _restore_search_list(expected: list[str]) -> None:
    if _search_list() != expected:
        _security(["list-keychains", "-d", "user", "-s", *expected])


@pytest.fixture
def temp_keychain(tmp_path: Path) -> Iterator[Path]:
    path = tmp_path / "honeyjar-test.keychain-db"
    assert " " not in str(path)
    password = secrets.token_hex(16)
    before = _search_list()
    # The keychain password goes through stdin, like every other secret.
    created = _security(["-i"], f"create-keychain -p {password} {path}\n")
    assert created.returncode == 0, "could not create the temporary keychain"
    _restore_search_list(before)
    unlocked = _security(["-i"], f"unlock-keychain -p {password} {path}\n")
    assert unlocked.returncode == 0
    try:
        yield path
    finally:
        _security(["delete-keychain", str(path)])
        _restore_search_list(before)


def test_store_round_trip(temp_keychain: Path) -> None:
    store = MacKeychain(temp_keychain, protect=False)
    assert store.available()
    account = f"test-{secrets.token_hex(4)}"
    secret = secrets.token_bytes(32)
    store.put(account, secret)
    assert store.get(account) == secret
    store.put(account, secret[::-1])  # -U updates in place
    assert store.get(account) == secret[::-1]
    store.delete(account)
    with pytest.raises(KeychainError, match="no backup key"):
        store.get(account)
    # The default keychains (including login) never saw the item.
    found = _security(["find-generic-password", "-s", keychain.SERVICE, "-a", account])
    assert found.returncode == NOT_FOUND


def _tree(home: Path) -> dict[str, tuple[str, int]]:
    state = {}
    for path in sorted(home.rglob("*")):
        rel = path.relative_to(home).as_posix()
        if rel.startswith(".honeyjar"):
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "dir"
        state[rel] = (digest, path.lstat().st_mode & 0o7777)
    return state


def test_harden_apply_and_undo_with_real_keychain(
    fake_home: Path, temp_keychain: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unprotected items: CI has no one to answer a confirmation dialog.
    store = MacKeychain(temp_keychain, protect=False)
    monkeypatch.setattr(keychain, "default_store", lambda _service=keychain.SERVICE: store)
    (fake_home / ".netrc").chmod(0o644)
    original = _tree(fake_home)
    runner = CliRunner()
    applied = runner.invoke(app, ["harden", "--home", str(fake_home), "--apply"], input="a\n")
    assert applied.exit_code == 0, applied.output
    assert _tree(fake_home) != original
    runs = sorted((fake_home / ".honeyjar/backups").iterdir())
    run_id = runs[-1].name
    assert len(store.get(run_id)) == 32
    undone = runner.invoke(app, ["undo", "--home", str(fake_home)])
    assert undone.exit_code == 0, undone.output
    assert _tree(fake_home) == original
    found = _security(["find-generic-password", "-s", keychain.SERVICE, "-a", run_id])
    assert found.returncode == NOT_FOUND
