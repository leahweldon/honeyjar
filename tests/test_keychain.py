from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from honeyjar import keychain
from honeyjar.keychain import (
    KeychainError,
    MacKeychain,
    MemoryStore,
    SecretToolStore,
)

ORIGINAL_DEFAULT_STORE = keychain.default_store
ORIGINAL_RUN = keychain._run
SECRET = bytes(range(32))


class Recorder:
    """Fake process runner that records every call."""

    def __init__(self, returncode: int = 0, stdout: str = "") -> None:
        self.calls: list[tuple[list[str], str | None]] = []
        self.returncode = returncode
        self.stdout = stdout

    def __call__(self, argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        self.calls.append((argv, stdin))
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, "")

    def argv_text(self) -> str:
        return " ".join(" ".join(argv) for argv, _ in self.calls)


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    rec = Recorder()
    monkeypatch.setattr(keychain, "_run", rec)
    return rec


def test_blocked_by_default() -> None:
    with pytest.raises(RuntimeError, match="blocked in tests"):
        MacKeychain(Path("/tmp/x.keychain-db")).get("run")  # noqa: S108


def test_mac_put_sends_secret_on_stdin_only(recorder: Recorder, tmp_path: Path) -> None:
    store = MacKeychain(tmp_path / "test.keychain-db")
    store.put("20261129T120000Z", SECRET)
    [(argv, stdin)] = recorder.calls
    assert argv == [keychain.SECURITY, "-i"]
    assert stdin is not None
    assert SECRET.hex() in stdin
    assert stdin.endswith(f" {tmp_path / 'test.keychain-db'}\n")
    assert SECRET.hex() not in recorder.argv_text()


def test_mac_get_and_delete_arguments(recorder: Recorder, tmp_path: Path) -> None:
    store = MacKeychain(tmp_path / "k.keychain-db")
    recorder.stdout = SECRET.hex() + "\n"
    assert store.get("run1") == SECRET
    store.delete("run1")
    assert [argv[1] for argv, _ in recorder.calls] == [
        "find-generic-password",
        "delete-generic-password",
    ]
    for argv, stdin in recorder.calls:
        assert argv[-1] == str(tmp_path / "k.keychain-db")
        assert stdin is None
        assert SECRET.hex() not in " ".join(argv)


def test_mac_default_keychain_has_no_path(recorder: Recorder) -> None:
    recorder.stdout = SECRET.hex()
    MacKeychain().get("run1")
    assert recorder.calls[0][0][-1] == "-w"


@pytest.mark.parametrize(
    ("code", "message"),
    [(44, "no item run1"), (1, "security exit 1"), (124, "confirmation dialog may be waiting")],
)
def test_mac_get_errors_never_echo_output(recorder: Recorder, code: int, message: str) -> None:
    recorder.returncode = code
    recorder.stdout = SECRET.hex()
    with pytest.raises(KeychainError, match=message) as info:
        MacKeychain().get("run1")
    assert SECRET.hex() not in str(info.value)


def test_mac_put_and_delete_errors(recorder: Recorder) -> None:
    recorder.returncode = 50
    with pytest.raises(KeychainError, match="security exit 50"):
        MacKeychain().put("run1", SECRET)
    with pytest.raises(KeychainError, match="security exit 50"):
        MacKeychain().delete("run1")
    recorder.returncode = 44
    MacKeychain().delete("run1")  # already gone is fine


def test_mac_refuses_unsafe_tokens(recorder: Recorder, tmp_path: Path) -> None:
    with pytest.raises(KeychainError, match="unsupported characters"):
        MacKeychain(tmp_path / "with space.keychain-db").put("run1", SECRET)
    assert recorder.calls == []


def test_malformed_stored_value(recorder: Recorder) -> None:
    recorder.stdout = "not hex"
    with pytest.raises(KeychainError, match="malformed"):
        MacKeychain().get("run1")


def test_secret_tool_uses_stdin(recorder: Recorder) -> None:
    store = SecretToolStore()
    store.put("run1", SECRET)
    recorder.stdout = SECRET.hex()
    assert store.get("run1") == SECRET
    store.delete("run1")
    assert [argv[:2] for argv, _ in recorder.calls] == [
        ["secret-tool", "store"],
        ["secret-tool", "lookup"],
        ["secret-tool", "clear"],
    ]
    assert recorder.calls[0][1] == SECRET.hex()
    assert SECRET.hex() not in recorder.argv_text()


def test_secret_tool_errors(recorder: Recorder) -> None:
    recorder.returncode = 1
    with pytest.raises(KeychainError, match="secret-tool exit 1"):
        SecretToolStore().put("run1", SECRET)
    with pytest.raises(KeychainError, match="no item run1"):
        SecretToolStore().get("run1")


def test_availability(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sys, "platform", "darwin")
    assert MacKeychain().available()
    assert not SecretToolStore().available()
    assert isinstance(ORIGINAL_DEFAULT_STORE(), MacKeychain)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/bus")
    assert not MacKeychain().available()
    assert isinstance(ORIGINAL_DEFAULT_STORE(), SecretToolStore)
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS")
    assert ORIGINAL_DEFAULT_STORE() is None


def test_memory_store() -> None:
    store = MemoryStore()
    store.put("a", SECRET)
    assert store.get("a") == SECRET
    store.delete("a")
    store.delete("a")
    with pytest.raises(KeychainError):
        store.get("a")


def test_conftest_swaps_default_store(memory_keychain: MemoryStore) -> None:
    assert keychain.default_store() is memory_keychain


def test_items_are_protected_by_default(recorder: Recorder, tmp_path: Path) -> None:
    MacKeychain(tmp_path / "k.keychain-db").put("run1", SECRET)
    MacKeychain().put("run2", SECRET)
    MacKeychain(protect=False).put("run3", SECRET)
    protected, default_keychain, unprotected = (stdin or "" for _, stdin in recorder.calls)
    assert f' -T "" {tmp_path / "k.keychain-db"}\n' in protected
    assert default_keychain.endswith(' -T ""\n')
    assert "-T" not in unprotected.split()


def test_service_is_configurable(recorder: Recorder) -> None:
    store = MacKeychain(service=keychain.VAULT_SERVICE)
    store.put("npm", SECRET)
    recorder.stdout = SECRET.hex()
    store.get("npm")
    store.delete("npm")
    assert "-s honeyjar -a npm" in (recorder.calls[0][1] or "")
    for argv, _ in recorder.calls[1:]:
        assert argv[argv.index("-s") + 1] == "honeyjar"
    SecretToolStore(service="honeyjar").put("npm", SECRET)
    assert recorder.calls[-1][0][-3:] == ["honeyjar", "account", "npm"]


def test_timeout_becomes_an_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    def hang(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd="security", timeout=1)

    monkeypatch.setattr(subprocess, "run", hang)
    result = ORIGINAL_RUN(["/usr/bin/security", "find-generic-password"], None)
    assert result.returncode == keychain.TIMED_OUT


def test_default_store_uses_the_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(sys, "platform", "darwin")
    store = ORIGINAL_DEFAULT_STORE(keychain.VAULT_SERVICE)
    assert isinstance(store, MacKeychain)
    assert (store.service, store.protect) == ("honeyjar", True)
