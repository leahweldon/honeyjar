from __future__ import annotations

import json
import shutil
import socket
from dataclasses import dataclass
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FAKE_HOME_SRC = FIXTURES_DIR / "fake_home"
FAKE_HOME_MANIFEST = FIXTURES_DIR / "fake_home_manifest.json"

# Files that hold private material get owner-only permissions, as on a real machine.
_PRIVATE_FILES = (".ssh/id_ed25519", ".ssh/id_rsa_deploy")


@dataclass(frozen=True, slots=True)
class PlantedSecret:
    path: str
    kind: str
    value: str
    encoding: str | None = None


def load_manifest() -> list[PlantedSecret]:
    data = json.loads(FAKE_HOME_MANIFEST.read_text(encoding="utf-8"))
    return [PlantedSecret(**entry) for entry in data["secrets"]]


@pytest.fixture(autouse=True)
def sandbox_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point HOME at an empty temp dir so no test can reach the real home."""
    sandbox = tmp_path_factory.mktemp("sandbox_home")
    monkeypatch.setenv("HOME", str(sandbox))
    monkeypatch.setenv("USERPROFILE", str(sandbox))
    monkeypatch.delenv("HONEYJAR_HOME", raising=False)
    return sandbox


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that opens an outbound connection."""

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("network access is not allowed in tests")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)


@pytest.fixture
def fake_home(tmp_path: Path) -> Path:
    """A writable copy of tests/fixtures/fake_home."""
    home = tmp_path / "home"
    shutil.copytree(FAKE_HOME_SRC, home)
    for rel in _PRIVATE_FILES:
        (home / rel).chmod(0o600)
    return home


@pytest.fixture
def planted_secrets() -> list[PlantedSecret]:
    return load_manifest()
