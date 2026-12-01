"""Moving file-based secrets into the vault.

Each migration re-reads its file, works out which secrets to move, stores
them in the vault and reads each one back before the file is touched. Only
then is the original backed up (encrypted) and the file rewritten. If storing
or verifying fails, the vault items created so far are removed again and the
file is left alone.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from honeyjar.detectors.parsers import load_ini, parse_dotenv
from honeyjar.heuristics import SecretMatch, classify_value, env_reference, is_placeholder
from honeyjar.vault import Vault, VaultError, slug

_TIMEOUT = 30


class MigrationSkipped(Exception):  # noqa: N818 - control flow, carries the reason
    pass


@dataclass(frozen=True, slots=True)
class Move:
    """One secret to move: its vault name, value and the variable to expose it as."""

    name: str
    value: str
    env: str


Leave = Callable[[str], bool]


def _keep_all(_value: str) -> bool:
    return False


class Transform(Protocol):
    """Rewrite a file's text; ``leave`` names values to keep in place (tripwire decoys)."""

    def __call__(self, text: str, *, leave: Leave = ...) -> tuple[str, list[Move]]: ...


# --- storing in the vault ---------------------------------------------------------


def store_moves(vault: Vault, moves: list[Move]) -> list[str]:
    """Store and verify every move. Returns the names created (not reused).

    Raises MigrationSkipped, after removing anything it created, if a value
    cannot be stored or does not read back.
    """
    created: list[str] = []
    try:
        for move in moves:
            if vault.has(move.name):
                if vault.matches(move.name, move.value):
                    continue
                raise MigrationSkipped(
                    f"the vault already has a different {move.name}; remove or rename it first"
                )
            vault.put(move.name, move.value)
            created.append(move.name)
            if not vault.matches(move.name, move.value):
                raise MigrationSkipped(
                    f"{move.name} did not read back from the keychain; nothing was changed"
                )
    except (MigrationSkipped, VaultError) as exc:
        for name in created:
            with contextlib.suppress(VaultError):
                vault.remove(name)
        if isinstance(exc, VaultError):
            raise MigrationSkipped(f"could not store in the vault: {exc}") from None
        raise
    return created


# --- npm --------------------------------------------------------------------------

_NPM_TOKEN = re.compile(r"^(\s*//([^/\s]+)/[^=\s]*:_authToken\s*=\s*)(\S.*?)(\s*)$")


def npm_names(host: str) -> tuple[str, str]:
    if host == "registry.npmjs.org":
        return "npm", "NPM_TOKEN"
    name = slug(f"npm-{host}")
    return name, "NPM_TOKEN_" + re.sub(r"[^A-Z0-9]", "_", host.upper())


def migrate_npmrc(text: str, *, leave: Leave = _keep_all) -> tuple[str, list[Move]]:
    """Replace literal ``_authToken`` values with ``${VAR?}`` references.

    ``${VAR?}`` makes npm use an empty value when the variable is unset,
    instead of sending the literal text as a token.
    """
    lines = text.splitlines(keepends=True)
    moves: list[Move] = []
    for i, line in enumerate(lines):
        body = line.rstrip("\r\n")
        match = _NPM_TOKEN.match(body)
        if not match:
            continue
        value = match.group(3).strip().strip("'\"")
        if env_reference(value) or is_placeholder(value) or leave(value):
            continue
        name, env = npm_names(match.group(2))
        moves.append(Move(name, value, env))
        lines[i] = f"{match.group(1)}${{{env}?}}{match.group(4)}{line[len(body) :]}"
    return "".join(lines), moves


# --- PyPI -------------------------------------------------------------------------

_PASSWORD_LINE = re.compile(r"^\s*password\s*[=:]")
_SECTION = re.compile(r"^\s*\[\s*([^\]]+?)\s*\]\s*$")


def pypi_name(section: str) -> str:
    return "pypi" if section == "pypi" else slug(f"pypi-{section}")


def migrate_pypirc(text: str, *, leave: Leave = _keep_all) -> tuple[str, list[Move]]:
    """Remove literal ``password`` lines; twine then reads ``TWINE_PASSWORD``."""
    config = load_ini(text)
    secrets: dict[str, str] = {}
    for section in config.sections():
        if section == "distutils" or not config.has_option(section, "password"):
            continue
        value = config.get(section, "password").strip()
        if value and not env_reference(value) and not is_placeholder(value) and not leave(value):
            secrets[section] = value
    if not secrets:
        return text, []
    out: list[str] = []
    current: str | None = None
    for line in text.splitlines(keepends=True):
        header = _SECTION.match(line.rstrip("\r\n"))
        if header:
            current = header.group(1)
        if current in secrets and _PASSWORD_LINE.match(line):
            continue
        out.append(line)
    moves = [Move(pypi_name(s), v, "TWINE_PASSWORD") for s, v in secrets.items()]
    return "".join(out), moves


# --- shell startup files and AI tool configs ---------------------------------------

_ENV_KEY = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _literal_secret(key: str, value: str) -> bool:
    match = classify_value(key, value)
    return (
        isinstance(match, SecretMatch)
        and match.secret == value.strip()
        and bool(_ENV_KEY.match(key))
    )


def migrate_shellrc(text: str, *, leave: Leave = _keep_all) -> tuple[str, list[Move]]:
    """Replace ``export KEY=secret`` lines with a comment naming the vault item."""
    lines = text.splitlines(keepends=True)
    moves: list[Move] = []
    for number, key, value in parse_dotenv(text):
        if "$" in value or "`" in value or not _literal_secret(key, value) or leave(value):
            continue
        name = slug(key)
        moves.append(Move(name, value, key))
        ending = lines[number - 1][len(lines[number - 1].rstrip("\r\n")) :] or "\n"
        lines[number - 1] = (
            f"# {key} moved to the honeyjar vault as {name}; for commands that need it run: "
            f"honeyjar exec --secret {name}={key} -- <command>{ending}"
        )
    return "".join(lines), moves


def _walk_env(node: Any) -> Iterator[tuple[dict[str, Any], str]]:
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                if isinstance(value, str):
                    yield current, key
                else:
                    stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def _indent(text: str) -> int:
    for line in text.splitlines()[1:]:
        stripped = len(line) - len(line.lstrip(" "))
        if stripped:
            return stripped
    return 2


def migrate_json(*, reference: bool) -> Transform:
    """Move ``ENV_NAME: "secret"`` entries out of a JSON config.

    With ``reference`` the value becomes ``${ENV_NAME}`` (Claude Code expands
    these in MCP server settings); otherwise the entry is removed and the tool
    should be run under ``honeyjar exec``.
    """

    def transform(text: str, *, leave: Leave = _keep_all) -> tuple[str, list[Move]]:
        data = json.loads(text)
        moves: list[Move] = []
        for holder, key in list(_walk_env(data)):
            value = holder[key]
            if not _literal_secret(key, value) or leave(value):
                continue
            moves.append(Move(slug(key), value, key))
            if reference:
                holder[key] = f"${{{key}}}"
            else:
                del holder[key]
        if not moves:
            return text, []
        out = json.dumps(data, indent=_indent(text), ensure_ascii=False)
        return out + ("\n" if text.endswith("\n") else ""), moves

    return transform


# --- git credentials ----------------------------------------------------------------


def run_helper(argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
    """Run git or a git credential helper. Tests replace this."""
    try:
        return subprocess.run(  # noqa: S603 - fixed helper path, credentials on stdin
            argv, input=stdin, capture_output=True, text=True, check=False, timeout=_TIMEOUT
        )
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(argv, 1, "", "")


def helper_name(platform: str | None = None) -> str:
    return "osxkeychain" if (platform or sys.platform) == "darwin" else "libsecret"


def find_helper(git: str, platform: str | None = None) -> str | None:
    """Path of git's keychain credential helper, or None if it is not installed.

    git runs ``credential-<name>`` from its exec path or, failing that, from
    PATH; installers such as git-scm.com's for macOS put the helper next to
    ``git`` rather than in the exec path.
    """
    name = f"git-credential-{helper_name(platform)}"
    folders = []
    result = run_helper([git, "--exec-path"], None)
    if result.returncode == 0 and result.stdout.strip():
        folders.append(Path(result.stdout.strip()))
    folders += [Path(git).parent, Path(os.path.realpath(git)).parent]
    for folder in folders:
        candidate = folder / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


@dataclass(frozen=True, slots=True)
class GitCredential:
    protocol: str
    host: str
    username: str
    password: str = field(repr=False)

    def attributes(self, *, with_password: bool) -> str:
        lines = [f"protocol={self.protocol}", f"host={self.host}", f"username={self.username}"]
        if with_password:
            lines.append(f"password={self.password}")
        return "\n".join(lines) + "\n\n"

    def public(self) -> dict[str, str]:
        return {"protocol": self.protocol, "host": self.host, "username": self.username}


def parse_git_credentials(text: str) -> list[GitCredential]:
    found = []
    for line in text.splitlines():
        try:
            parts = urlsplit(line.strip())
            password, host = parts.password, parts.hostname
        except ValueError:
            continue
        if parts.scheme and host and password and not is_placeholder(password):
            port = f":{parts.port}" if parts.port else ""
            found.append(GitCredential(parts.scheme, host + port, parts.username or "", password))
    return found


def import_git_credentials(helper: str, credentials: list[GitCredential]) -> None:
    """Store each credential with the helper and check it reads back.

    On any failure the entries stored so far are erased and MigrationSkipped
    is raised, so the plaintext file is never removed.
    """
    stored: list[GitCredential] = []
    try:
        for cred in credentials:
            result = run_helper([helper, "store"], cred.attributes(with_password=True))
            if result.returncode != 0:
                raise MigrationSkipped(f"the credential helper could not store {cred.host}")
            stored.append(cred)
            got = run_helper([helper, "get"], cred.attributes(with_password=False))
            if f"password={cred.password}" not in got.stdout.splitlines():
                raise MigrationSkipped(f"{cred.host} did not read back from the credential helper")
    except MigrationSkipped:
        erase_git_credentials(helper, [c.public() for c in stored])
        raise


def erase_git_credentials(helper: str, entries: list[dict[str, str]]) -> None:
    for entry in entries:
        attributes = "".join(f"{k}={v}\n" for k, v in entry.items()) + "\n"
        run_helper([helper, "erase"], attributes)


_HELPER_LINE = re.compile(r"^\s*helper\s*=")


def use_helper_in_gitconfig(text: str, helper: str) -> str:
    """Point ``[credential] helper`` at ``helper``, replacing ``store`` helpers."""
    lines = text.splitlines(keepends=True)
    section = None
    out: list[str] = []
    replaced = False
    for line in lines:
        header = _SECTION.match(line.rstrip("\r\n"))
        if header:
            section = header.group(1).lower()
        if section == "credential" and _HELPER_LINE.match(line):
            if not replaced:
                indent = line[: len(line) - len(line.lstrip())]
                out.append(f"{indent}helper = {helper}\n")
                replaced = True
            continue
        out.append(line)
    if not replaced:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        out.append(f"[credential]\n\thelper = {helper}\n")
    return "".join(out)
