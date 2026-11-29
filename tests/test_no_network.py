"""honeyjar must not talk to the network. See SECURITY.md."""

from __future__ import annotations

import ast
import socket
from pathlib import Path

import pytest

import honeyjar

PACKAGE_DIR = Path(honeyjar.__file__).parent

NETWORK_MODULES = {
    "socket",
    "ssl",
    "http",
    "urllib",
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


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.parametrize("path", sorted(PACKAGE_DIR.rglob("*.py")), ids=lambda p: p.name)
def test_package_imports_no_network_modules(path: Path) -> None:
    assert not _imported_roots(path) & NETWORK_MODULES


def test_sockets_are_blocked_during_tests() -> None:
    with pytest.raises(RuntimeError, match="network access"):
        socket.create_connection(("192.0.2.1", 80), timeout=0.1)
