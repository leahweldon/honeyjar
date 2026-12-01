"""SSH private keys in ~/.ssh and those named by IdentityFile in ~/.ssh/config."""

from __future__ import annotations

import base64
import binascii
import re
import struct
from collections.abc import Iterable
from enum import Enum
from pathlib import Path
from typing import ClassVar, override

from honeyjar.detectors.base import MAX_FILE_BYTES, Detector, ScanContext, SourceFile
from honeyjar.models import Issue, Risk

_BLOCK = re.compile(
    r"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----(.*?)-----END \1PRIVATE KEY-----",
    re.DOTALL,
)
_OPENSSH_MAGIC = b"openssh-key-v1\x00"
_NOT_KEYS = {"config", "known_hosts", "known_hosts.old", "authorized_keys", "environment"}
_IDENTITY_FILE = re.compile(r"^\s*IdentityFile\s*=?\s*(.+?)\s*$", re.IGNORECASE)


class Protection(Enum):
    NONE = "none"
    ENCRYPTED = "encrypted"
    UNKNOWN = "unknown"


_CLASSIFICATION = {
    Protection.NONE: (Risk.HIGH, "private key without a passphrase"),
    Protection.UNKNOWN: (Risk.HIGH, "private key; passphrase protection could not be confirmed"),
    Protection.ENCRYPTED: (Risk.LOW, "passphrase-protected private key"),
}


class SshDetector(Detector):
    name: ClassVar[str] = "ssh"
    title: ClassVar[str] = "SSH keys"

    @override
    def candidates(self, ctx: ScanContext, issues: list[Issue]) -> Iterable[Path]:
        ssh_dir = ctx.home / ".ssh"
        if ssh_dir.is_dir() and ctx.allowed(ssh_dir):
            for path in sorted(ssh_dir.iterdir()):
                if path.name not in _NOT_KEYS and path.suffix != ".pub":
                    yield path
        yield from _identity_files(ctx)

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        for match in _BLOCK.finditer(src.text):
            label, block = match.group(1), match.group(2)
            body_lines = [ln.strip() for ln in block.strip().splitlines()]
            headers = [ln for ln in body_lines if ":" in ln]
            body = "".join(ln for ln in body_lines if ln and ":" not in ln)
            if not body:
                continue
            risk, reason = _CLASSIFICATION[protection(label, headers, body)]
            line = src.text.count("\n", 0, match.start()) + 1
            src.add(body, "ssh private key", risk, reason, line=line)


def protection(label: str, headers: list[str], body: str) -> Protection:
    """Whether a PEM/OpenSSH private key block is passphrase-protected."""
    if "ENCRYPTED" in label or any("ENCRYPTED" in h for h in headers):
        return Protection.ENCRYPTED
    if label.strip() != "OPENSSH":
        # Traditional PEM and unencrypted PKCS#8 carry no encryption headers.
        return Protection.NONE
    try:
        blob = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return Protection.UNKNOWN
    if not blob.startswith(_OPENSSH_MAGIC):
        return Protection.UNKNOWN
    offset = len(_OPENSSH_MAGIC)
    try:
        (length,) = struct.unpack_from(">I", blob, offset)
    except struct.error:
        return Protection.UNKNOWN
    cipher = blob[offset + 4 : offset + 4 + length]
    if not cipher:
        return Protection.UNKNOWN
    return Protection.NONE if cipher == b"none" else Protection.ENCRYPTED


def _identity_files(ctx: ScanContext) -> Iterable[Path]:
    config = ctx.home / ".ssh/config"
    try:
        if not ctx.allowed(config) or ctx.is_decoy_file(config):
            return
        if config.stat().st_size > MAX_FILE_BYTES:
            return
        text = config.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for line in text.splitlines():
        match = _IDENTITY_FILE.match(line)
        if not match:
            continue
        raw = match.group(1).strip("\"'").replace("%d", "~")
        if "%" in raw:
            continue
        path = ctx.expand_user(raw)
        if path is not None:
            yield path
