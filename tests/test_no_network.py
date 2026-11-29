"""honeyjar must not talk to the network. See SECURITY.md."""

from __future__ import annotations

import ast
import socket
from pathlib import Path

import pytest

import honeyjar

PACKAGE_DIR = Path(honeyjar.__file__).parent

# Banned modules and everything below them. urllib.parse is allowed: it only
# splits strings.
NETWORK_MODULES = {
    "socket",
    "ssl",
    "http",
    "urllib.request",
    "urllib.robotparser",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
    "asyncio",
    "requests",
    "httpx",
    "aiohttp",
    "urllib3",
    "websocket",
    "websockets",
    "grpc",
    "paramiko",
}


def _imported_modules(path: Path) -> set[str]:
    """Fully qualified names of absolute imports, including ``from x import y`` as ``x.y``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def _is_banned(module: str) -> bool:
    return any(module == m or module.startswith(m + ".") for m in NETWORK_MODULES)


@pytest.mark.parametrize("path", sorted(PACKAGE_DIR.rglob("*.py")), ids=lambda p: p.name)
def test_package_imports_no_network_modules(path: Path) -> None:
    assert not {m for m in _imported_modules(path) if _is_banned(m)}


@pytest.mark.parametrize(
    ("module", "banned"),
    [
        ("socket", True),
        ("http.client", True),
        ("urllib.request", True),
        ("urllib.parse", False),
        ("urllib", False),
        ("sockets_helper", False),
    ],
)
def test_ban_matching(module: str, banned: bool) -> None:
    assert _is_banned(module) is banned


def test_from_import_is_qualified(tmp_path: Path) -> None:
    source = tmp_path / "mod.py"
    source.write_text("from urllib import request\nimport urllib.parse\n")
    assert {"urllib.request", "urllib.parse"} <= _imported_modules(source)


def test_sockets_are_blocked_during_tests() -> None:
    with pytest.raises(RuntimeError, match="network access"):
        socket.create_connection(("192.0.2.1", 80), timeout=0.1)
