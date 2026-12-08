from __future__ import annotations

import json
import shutil
import socket
from dataclasses import dataclass
from pathlib import Path

import pytest

from honeyjar import keychain, migrations
from honeyjar.tripwire import monitor

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FAKE_HOME_SRC = FIXTURES_DIR / "fake_home"
FAKE_HOME_MANIFEST = FIXTURES_DIR / "fake_home_manifest.json"


@dataclass(frozen=True, slots=True)
class PlantedSecret:
    path: str
    type: str
    risk: str
    value: str
    encoding: str | None = None


@dataclass(frozen=True, slots=True)
class PlantedIdentifier:
    """A FAKE- value that is not a secret (e.g. an AWS access key ID)."""

    path: str
    value: str


def _manifest() -> dict[str, list[dict[str, str]]]:
    data: dict[str, list[dict[str, str]]] = json.loads(
        FAKE_HOME_MANIFEST.read_text(encoding="utf-8")
    )
    return data


def load_manifest() -> list[PlantedSecret]:
    return [PlantedSecret(**entry) for entry in _manifest()["secrets"]]


def load_identifiers() -> list[PlantedIdentifier]:
    return [PlantedIdentifier(**entry) for entry in _manifest()["identifiers"]]


@pytest.fixture(autouse=True)
def sandbox_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point HOME at an empty temp dir so no test can reach the real home."""
    sandbox = tmp_path_factory.mktemp("sandbox_home")
    monkeypatch.setenv("HOME", str(sandbox))
    monkeypatch.setenv("USERPROFILE", str(sandbox))
    monkeypatch.delenv("HONEYJAR_HOME", raising=False)
    for name in ("UV_TOOL_BIN_DIR", "PIPX_BIN_DIR", "XDG_BIN_HOME"):  # where tools are found
        monkeypatch.delenv(name, raising=False)
    return sandbox


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that opens an outbound connection."""

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("network access is not allowed in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)


@pytest.fixture(autouse=True)
def memory_keychain(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> keychain.MemoryStore:
    """Replace the OS keychain with in-memory stores, one per service.

    Returns the store for backup keys; ``keychain.default_store(VAULT_SERVICE)``
    gives the vault's.

    Keychain commands are blocked unless a test is marked ``real_keychain``
    (opt-in integration tests that use a temporary keychain).
    """
    stores: dict[str, keychain.MemoryStore] = {keychain.SERVICE: keychain.MemoryStore()}

    def fake_default_store(service: str = keychain.SERVICE) -> keychain.MemoryStore:
        return stores.setdefault(service, keychain.MemoryStore())

    store = stores[keychain.SERVICE]
    if request.node.get_closest_marker("real_keychain") is None:
        monkeypatch.setattr(keychain, "default_store", fake_default_store)

        def refuse(argv: list[str], _stdin: str | None) -> None:
            raise RuntimeError(f"keychain command blocked in tests: {argv[0]}")

        monkeypatch.setattr(keychain, "_run", refuse)
    monkeypatch.setattr(migrations, "run_helper", refuse_helper)
    return store


def refuse_helper(argv: list[str], _stdin: str | None) -> None:
    raise AssertionError(f"git credential helper called in a test: {argv[1:]}")


@pytest.fixture(autouse=True)
def no_installed_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """Plans must not depend on which package managers the test machine has."""
    monkeypatch.setattr("honeyjar.harden.find_tools", lambda *_commands: [])


@pytest.fixture
def fake_home(tmp_path: Path) -> Path:
    """A writable copy of tests/fixtures/fake_home with owner-only permissions.

    Fixed permissions keep expected risk levels independent of the checkout's umask.
    """
    home = tmp_path / "home"
    # A local run against the fixture may have left a key there; never copy it.
    shutil.copytree(FAKE_HOME_SRC, home, ignore=shutil.ignore_patterns(".honeyjar"))
    for path in home.rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)
    home.chmod(0o700)
    return home.resolve()


@pytest.fixture
def planted_secrets() -> list[PlantedSecret]:
    return load_manifest()


@pytest.fixture
def planted_identifiers() -> list[PlantedIdentifier]:
    return load_identifiers()


@pytest.fixture(autouse=True)
def notifications(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Record desktop notifications instead of showing them, on every OS.

    notify-send counts as installed, so Linux runners without it record too.
    """
    sent: list[list[str]] = []
    monkeypatch.setattr("honeyjar.tripwire.alerts.run_notifier", sent.append)
    monkeypatch.setattr("honeyjar.tripwire.alerts.notify_send", lambda: "/usr/bin/notify-send")
    return sent


@pytest.fixture(autouse=True)
def no_launchctl_or_ps(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never ask launchd or ps about real processes; tests that need answers fake them."""

    def refuse(*args: object, **_kwargs: object) -> None:
        raise AssertionError(f"real launchctl or ps called in a test: {args}")

    monkeypatch.setattr("honeyjar.tripwire.monitor.launchctl_print", refuse)
    monkeypatch.setattr("honeyjar.tripwire.eslog.parent_exe", refuse)


@pytest.fixture(autouse=True)
def no_system_library(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Point the monitor's root-side paths at an empty temp folder, never /Library."""
    empty = tmp_path_factory.mktemp("no_library")
    layout = monitor.Layout(root=empty / "honeyjar", daemons=empty / "LaunchDaemons",
                            logs=empty / "Logs")  # fmt: skip
    monkeypatch.setattr(monitor, "LAYOUT", layout)
