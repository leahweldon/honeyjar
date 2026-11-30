"""The honeyjar vault: named secrets kept in the OS keychain.

Values live only in the keychain under the ``honeyjar`` service. A small
index at ``<home>/.honeyjar/vault.json`` records names and creation dates so
``honeyjar vault list`` never has to read a secret (on macOS every read asks
for confirmation). The index never holds values.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from honeyjar.files import atomic_write, ensure_private_dir, write_private
from honeyjar.keychain import KeychainError, SecretStore

INDEX = Path(".honeyjar/vault.json")
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TIME = "%Y-%m-%dT%H:%M:%SZ"

NO_KEYCHAIN = (
    "No OS keychain is available (macOS Keychain through `security`, or the Linux Secret "
    "Service through `secret-tool` with a D-Bus session), so the vault cannot be used."
)


class VaultError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class VaultItem:
    name: str
    created: datetime


def check_name(name: str) -> str:
    if not _NAME.match(name):
        raise VaultError(
            f"invalid name {name!r}: use 1-64 lowercase letters, digits, '.', '_' or '-', "
            "starting with a letter or digit"
        )
    return name


def env_name(name: str) -> str:
    """Default environment variable for a vault item: ``npm-token`` -> ``NPM_TOKEN``."""
    return re.sub(r"[^A-Za-z0-9]", "_", name).upper()


def check_env(var: str) -> str:
    if not _ENV.match(var):
        raise VaultError(f"invalid environment variable name {var!r}")
    return var


def slug(text: str) -> str:
    """A valid vault name derived from free text, e.g. ``OPENAI_API_KEY`` -> ``openai-api-key``."""
    cleaned = re.sub(r"[^a-z0-9.]+", "-", text.lower()).strip("-._")
    return check_name(cleaned[:64] or "secret")


class Vault:
    def __init__(self, home: Path, store: SecretStore | None) -> None:
        self.home = home
        self.store = store

    @property
    def index_path(self) -> Path:
        return self.home / INDEX

    def _keychain(self) -> SecretStore:
        if self.store is None:
            raise VaultError(NO_KEYCHAIN)
        return self.store

    def _read_index(self) -> dict[str, str]:
        if not self.index_path.is_file():
            return {}
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
            return {str(k): str(v) for k, v in data["items"].items()}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            raise VaultError(f"{INDEX} is unreadable") from None

    def _write_index(self, items: dict[str, str]) -> None:
        ensure_private_dir(self.index_path.parent, self.home)
        text = json.dumps({"schema_version": 1, "items": dict(sorted(items.items()))}, indent=2)
        if self.index_path.exists():
            atomic_write(self.index_path, (text + "\n").encode(), mode=0o600)
        else:
            write_private(self.index_path, text + "\n", exclusive=True)

    def items(self) -> list[VaultItem]:
        return [
            VaultItem(name, datetime.strptime(created, _TIME).replace(tzinfo=UTC))
            for name, created in self._read_index().items()
        ]

    def has(self, name: str) -> bool:
        return name in self._read_index()

    def put(
        self, name: str, value: str, *, replace: bool = False, now: datetime | None = None
    ) -> None:
        """Store ``value`` under ``name``. Refuses to overwrite unless ``replace``."""
        check_name(name)
        if not value:
            raise VaultError("refusing to store an empty secret")
        items = self._read_index()
        if name in items and not replace:
            raise VaultError(f"{name} already exists; use --replace to overwrite it")
        try:
            self._keychain().put(name, value.encode("utf-8"))
        except KeychainError as exc:
            raise VaultError(str(exc)) from None
        created = (now or datetime.now(UTC)).astimezone(UTC).strftime(_TIME)
        items[name] = items.get(name, created) if replace else created
        self._write_index(items)

    def get(self, name: str) -> str:
        check_name(name)
        try:
            return self._keychain().get(name).decode("utf-8")
        except KeychainError as exc:
            raise VaultError(str(exc)) from None
        except UnicodeDecodeError:
            raise VaultError(f"{name} is not text") from None

    def matches(self, name: str, value: str) -> bool:
        """Whether reading ``name`` back gives ``value`` (on macOS this asks for confirmation)."""
        try:
            return self.get(name) == value
        except VaultError:
            return False

    def remove(self, name: str) -> None:
        check_name(name)
        items = self._read_index()
        try:
            self._keychain().delete(name)
        except KeychainError as exc:
            raise VaultError(str(exc)) from None
        if name in items:
            del items[name]
            self._write_index(items)
