"""OS keychain access for backup keys.

Backends: the macOS ``security`` CLI and the Linux Secret Service via
``secret-tool``, plus an in-memory store for tests. Secrets never appear in
process arguments: they are written to the child's stdin. Error messages
carry exit codes only, never command output, which may contain the secret.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Protocol

SERVICE = "honeyjar-backup"
#: Absolute path, so a `security` earlier on PATH cannot intercept the key.
SECURITY = "/usr/bin/security"
LABEL = "honeyjar-backup-key"
_TIMEOUT = 30
_NOT_FOUND_MAC = 44
# Tokens passed through `security -i`, which splits its input on whitespace.
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9@%+=:,./_-]+$")


class KeychainError(Exception):
    pass


class SecretStore(Protocol):
    kind: str

    def available(self) -> bool: ...
    def put(self, account: str, secret: bytes) -> None: ...
    def get(self, account: str) -> bytes: ...
    def delete(self, account: str) -> None: ...


def _run(argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        argv, input=stdin, capture_output=True, text=True, check=False, timeout=_TIMEOUT
    )


def _decode(output: str, what: str) -> bytes:
    try:
        return bytes.fromhex(output.strip())
    except ValueError:
        raise KeychainError(f"the stored {what} is malformed") from None


class MacKeychain:
    """macOS keychain through ``/usr/bin/security``.

    ``keychain`` selects a specific keychain file; by default the user's
    default keychain is used. Tests always pass a temporary keychain.
    """

    kind = "macos-keychain"

    def __init__(self, keychain: Path | None = None) -> None:
        self.keychain = keychain

    def _target(self) -> list[str]:
        return [str(self.keychain)] if self.keychain else []

    def available(self) -> bool:
        return sys.platform == "darwin" and shutil.which(SECURITY) is not None

    def put(self, account: str, secret: bytes) -> None:
        tokens = ["add-generic-password", "-U", "-s", SERVICE, "-a", account, "-l", LABEL,
                  "-w", secret.hex(), *self._target()]  # fmt: skip
        if not all(_SAFE_TOKEN.match(t) for t in tokens):
            raise KeychainError("keychain path or account contains unsupported characters")
        # The command, including the secret, goes to stdin, never to argv.
        result = _run([SECURITY, "-i"], " ".join(tokens) + "\n")
        if result.returncode != 0:
            raise KeychainError(f"could not store the key (security exit {result.returncode})")

    def get(self, account: str) -> bytes:
        argv = [SECURITY, "find-generic-password", "-s", SERVICE, "-a", account, "-w"]
        result = _run([*argv, *self._target()], None)
        if result.returncode == _NOT_FOUND_MAC:
            raise KeychainError(f"no backup key for {account} in the keychain")
        if result.returncode != 0:
            raise KeychainError(f"could not read the key (security exit {result.returncode})")
        return _decode(result.stdout, "backup key")

    def delete(self, account: str) -> None:
        argv = [SECURITY, "delete-generic-password", "-s", SERVICE, "-a", account]
        result = _run([*argv, *self._target()], None)
        if result.returncode not in (0, _NOT_FOUND_MAC):
            raise KeychainError(f"could not delete the key (security exit {result.returncode})")


class SecretToolStore:
    """Linux Secret Service (GNOME Keyring, KWallet) through ``secret-tool``."""

    kind = "secret-service"

    def available(self) -> bool:
        return (
            sys.platform.startswith("linux")
            and shutil.which("secret-tool") is not None
            and bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS"))
        )

    def _attributes(self, account: str) -> list[str]:
        return ["service", SERVICE, "account", account]

    def put(self, account: str, secret: bytes) -> None:
        argv = ["secret-tool", "store", f"--label={LABEL}", *self._attributes(account)]
        result = _run(argv, secret.hex())
        if result.returncode != 0:
            raise KeychainError(f"could not store the key (secret-tool exit {result.returncode})")

    def get(self, account: str) -> bytes:
        result = _run(["secret-tool", "lookup", *self._attributes(account)], None)
        if result.returncode != 0 or not result.stdout.strip():
            raise KeychainError(f"no backup key for {account} in the Secret Service")
        return _decode(result.stdout, "backup key")

    def delete(self, account: str) -> None:
        _run(["secret-tool", "clear", *self._attributes(account)], None)


class MemoryStore:
    """In-memory store for tests."""

    kind = "memory"

    def __init__(self) -> None:
        self.items: dict[str, bytes] = {}

    def available(self) -> bool:
        return True

    def put(self, account: str, secret: bytes) -> None:
        self.items[account] = secret

    def get(self, account: str) -> bytes:
        try:
            return self.items[account]
        except KeyError:
            raise KeychainError(f"no backup key for {account}") from None

    def delete(self, account: str) -> None:
        self.items.pop(account, None)


def default_store() -> SecretStore | None:
    """The OS keychain backend for this machine, or None if there is none."""
    for store in (MacKeychain(), SecretToolStore()):
        if store.available():
            return store
    return None
