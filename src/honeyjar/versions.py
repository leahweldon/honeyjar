"""Installed tool versions, read with ``<tool> --version``.

Only tools honeyjar may need to gate settings for are run, never Yarn (a
Corepack shim could download it). The command runs by absolute path with a
short timeout, no stdin, and ``COREPACK_ENABLE_NETWORK=0`` so a Corepack shim
for npm or pnpm cannot reach the network.
"""

from __future__ import annotations

import contextlib
import functools
import os
import re
import signal
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

Version = tuple[int, int, int]

TIMEOUT_SECONDS = 3.0
_VERSION = re.compile(r"(?<![\d.])(\d+)\.(\d+)(?:\.(\d+))?")
_BARE = re.compile(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?\s*$")
_NAMED = re.compile(r"^\s*[a-z][a-z0-9]*\s+v?(\d+)\.(\d+)(?:\.(\d+))?\b", re.IGNORECASE)

#: Install locations checked even when they are not on PATH.
KNOWN_DIRS = ("/usr/local/bin", "/opt/homebrew/bin", "/usr/bin")
#: Apple's stubs in /usr/bin that run the developer tools, or offer to install them.
APPLE_SHIMS = frozenset({"/usr/bin/pip3", "/usr/bin/pip", "/usr/bin/python3"})


def _as_version(match: re.Match[str]) -> Version:
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


def parse_version(text: str) -> Version | None:
    """The version in ``--version`` output.

    Prefers a line that is only a version (npm, pnpm, bun) or ``<name> X.Y.Z``
    (pip, uv), so a warning that mentions another version is not mistaken for
    it; otherwise the first ``X.Y[.Z]``.
    """
    lines = text.splitlines()
    for pattern in (_BARE, _NAMED):
        for line in lines:
            match = pattern.match(line)
            if match:
                return _as_version(match)
    match = _VERSION.search(text)
    return _as_version(match) if match else None


@functools.cache
def developer_dir() -> Path | None:
    """macOS developer tools folder (``xcode-select -p``), or None if not installed.

    ``xcode-select -p`` only prints the path; it never prompts to install.
    """
    try:
        result = subprocess.run(
            ["/usr/bin/xcode-select", "-p"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    path = Path(result.stdout.strip())
    return path if result.returncode == 0 and path.is_dir() else None


def _usable(path: str, platform: str | None = None) -> bool:
    """False for Apple's /usr/bin stubs when the developer tools are missing.

    Running such a stub would open a dialog offering to install them.
    ``platform`` is a parameter, not a ``sys.platform`` check, so the macOS
    branch type-checks on every OS.
    """
    if (platform or sys.platform) != "darwin" or path not in APPLE_SHIMS:
        return True
    tools = developer_dir()
    return tools is not None and (tools / "usr/bin" / Path(path).name).exists()


def find_executables(
    commands: Iterable[str],
    *,
    search_path: str | None = None,
    extra_dirs: Iterable[str] = KNOWN_DIRS,
) -> list[str]:
    """Every distinct install of ``commands`` on PATH and in the known folders.

    Installs are told apart by their real path, so symlinks to one binary count once.
    """
    folders = (os.environ.get("PATH", "") if search_path is None else search_path).split(os.pathsep)
    found: list[str] = []
    seen: set[str] = set()
    for folder in [*folders, *extra_dirs]:
        if not folder:
            continue
        for command in commands:
            path = Path(folder) / command
            if not (path.is_file() and os.access(path, os.X_OK)):
                continue
            candidate = str(path)
            real = os.path.realpath(path)
            if real in seen or not _usable(candidate):
                continue
            seen.add(real)
            found.append(candidate)
    return found


def show(version: Version) -> str:
    return ".".join(str(part) for part in version)


def tool_version(executable: str, *, timeout: float | None = None) -> Version | None:
    """Run ``executable --version`` and parse it. None if it fails or prints no version.

    The command runs in its own process group, and the whole group is killed on
    timeout, so a child it started cannot keep honeyjar waiting.
    """
    env = {**os.environ, "COREPACK_ENABLE_NETWORK": "0"}
    try:
        proc = subprocess.Popen(  # noqa: S603 - absolute path from PATH lookup, fixed args
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env=env,
            start_new_session=True,
        )
    except OSError:
        return None
    try:
        stdout, _ = proc.communicate(timeout=TIMEOUT_SECONDS if timeout is None else timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        return None
    if proc.returncode != 0:
        return None
    return parse_version(stdout)


def _kill_group(proc: subprocess.Popen[str]) -> None:
    if hasattr(os, "killpg"):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
    else:  # pragma: no cover - Windows
        proc.kill()
    proc.communicate()
