"""Opt-in integration tests for the real macOS keychain backend.

They create a temporary keychain file with ``security create-keychain`` and
delete it afterwards; the login keychain is never used. Run them with::

    HONEYJAR_KEYCHAIN_TESTS=1 uv run pytest tests/test_keychain_macos.py --no-cov

CI runs them on macos-latest, where no one can answer a keychain dialog. So
every `security` call, the tests' own and honeyjar's, has a hard timeout, and
a call that times out fails the test at once with a message saying a dialog
is probably waiting. The temporary keychain never locks itself, because a
locked keychain asks for its password in a dialog.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import NoReturn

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
#: Seconds any single `security` call may take before the test fails.
CALL_TIMEOUT = 10


def _dialog_failure(command: str) -> NoReturn:
    # Only the subcommand is named: arguments and stdin can hold keychain passwords.
    pytest.fail(
        f"`security {command}` did not finish within {CALL_TIMEOUT}s: a keychain dialog is "
        "probably waiting for an answer, and CI has no one to give it",
        pytrace=False,
    )


def _security(argv: list[str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # noqa: S603 - fixed argv
            [keychain.SECURITY, *argv],
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
            timeout=CALL_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        _dialog_failure(argv[0])


class Timeouts:
    """Lets one block expect a dialog; any other timed-out call fails the test."""

    def __init__(self) -> None:
        self.dialog_expected = False

    @contextlib.contextmanager
    def expect_dialog(self) -> Iterator[None]:
        self.dialog_expected = True
        try:
            yield
        finally:
            self.dialog_expected = False


@pytest.fixture(autouse=True)
def hard_timeout(monkeypatch: pytest.MonkeyPatch) -> Timeouts:
    """Cap honeyjar's own `security` calls too, and fail fast when one times out."""
    real_run = keychain._run
    timeouts = Timeouts()

    def run(argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        result = real_run(argv, stdin)
        if result.returncode == keychain.TIMED_OUT and not timeouts.dialog_expected:
            command = argv[1] if len(argv) > 1 else argv[0]
            if command == "-i" and stdin:
                command = f"-i ({stdin.split()[0]})"
            _dialog_failure(command)
        return result

    monkeypatch.setattr(keychain, "_TIMEOUT", CALL_TIMEOUT)
    monkeypatch.setattr(keychain, "_run", run)
    return timeouts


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
    # No settings flags: never lock on a timer or on sleep, so it never asks for its password.
    settings = _security(["set-keychain-settings", str(path)])
    assert settings.returncode == 0, "could not turn off auto-lock for the temporary keychain"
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
    with pytest.raises(KeychainError, match="no item"):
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


@pytest.mark.skipif(
    os.environ.get("CI") != "true",
    reason="CI only: on a desktop session the protected read opens a confirmation dialog",
)
def test_protected_items_are_not_read_silently(temp_keychain: Path, hard_timeout: Timeouts) -> None:
    """With ``-T ""`` no application is trusted, so `security -w` cannot read silently.

    CI has no one to answer the dialog: the read either fails at once (user
    interaction not allowed) or waits until the timeout. Both count as "not
    silent"; what matters is that the value is never returned. The read is capped
    at CALL_TIMEOUT like every other call.
    """
    account = f"test-{secrets.token_hex(4)}"
    secret = secrets.token_bytes(16)

    open_store = MacKeychain(temp_keychain, service="honeyjar-test-open", protect=False)
    open_store.put(account, secret)
    assert open_store.get(account) == secret  # unprotected: the creating app reads silently

    protected = MacKeychain(temp_keychain, service="honeyjar-test-protected")
    protected.put(account, secret)
    with (
        hard_timeout.expect_dialog(),
        pytest.raises(KeychainError, match=r"timed out|could not read"),
    ):
        protected.get(account)
    # The item exists; only reading its value needs confirmation.
    found = _security(["find-generic-password", "-s", "honeyjar-test-protected", "-a", account,
                       str(temp_keychain)])  # fmt: skip
    assert found.returncode == 0
    protected.delete(account)
    open_store.delete(account)
