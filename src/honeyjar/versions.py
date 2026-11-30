"""Installed tool versions, read with ``<tool> --version``.

Only tools honeyjar may need to gate settings for are run, never Yarn (a
Corepack shim could download it). The command runs by absolute path with a
short timeout, no stdin, and ``COREPACK_ENABLE_NETWORK=0`` so a Corepack shim
for npm or pnpm cannot reach the network.
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import subprocess

Version = tuple[int, int, int]

TIMEOUT_SECONDS = 3.0
_VERSION = re.compile(r"(?<![\d.])(\d+)\.(\d+)(?:\.(\d+))?")


def parse_version(text: str) -> Version | None:
    """The first ``X.Y[.Z]`` in ``text``, e.g. from ``pip 26.0.1 from ... (python 3.12)``."""
    match = _VERSION.search(text)
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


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
