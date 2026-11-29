"""Bounded search for .env files under project roots."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_MAX_DEPTH = 5
DOTENV_NAME = re.compile(r"^\.env(?:\..+)?$")

SKIP_DIRS = frozenset(
    {
        "node_modules", "bower_components", "vendor", "venv", "env", "virtualenv",
        "__pycache__", "site-packages", "dist", "build", "target", "out", "coverage",
        "Library", "Applications", "Pictures", "Music", "Movies", "AppData",
        "snap", "go", "pkg",
    }
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class DiscoveryLimits:
    max_depth: int = DEFAULT_MAX_DEPTH
    max_entries: int = 50_000
    time_limit: float = 10.0


@dataclass(slots=True)
class DiscoveryResult:
    paths: list[Path] = field(default_factory=list)
    entries: int = 0
    stopped: str | None = None


def _skip_dir(name: str) -> bool:
    # Hidden directories (.git, .venv, .cache, .npm, ...) and known bulk folders.
    return name.startswith(".") or name in SKIP_DIRS


def find_dotenv_files(
    roots: Iterable[Path],
    limits: DiscoveryLimits,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> DiscoveryResult:
    """Depth-first walk of ``roots`` collecting ``.env`` and ``.env.*`` files.

    Symlinks are never followed. The walk stops early, with ``stopped`` set,
    when the entry count or time limit is reached.
    """
    result = DiscoveryResult()
    found: set[Path] = set()
    deadline = clock() + limits.time_limit
    for root in roots:
        stack: list[tuple[Path, int]] = [(root, 0)]
        while stack:
            if clock() > deadline:
                result.stopped = f"time limit of {limits.time_limit:g}s reached"
                return _finish(result, found)
            directory, depth = stack.pop()
            try:
                with os.scandir(directory) as it:
                    entries = sorted(it, key=lambda e: e.name, reverse=True)
            except OSError:
                continue
            for entry in entries:
                result.entries += 1
                if result.entries > limits.max_entries:
                    result.stopped = f"limit of {limits.max_entries} entries reached"
                    return _finish(result, found)
                if entry.is_dir(follow_symlinks=False):
                    if depth < limits.max_depth and not _skip_dir(entry.name):
                        stack.append((Path(entry.path), depth + 1))
                elif entry.is_file(follow_symlinks=False) and DOTENV_NAME.match(entry.name):
                    found.add(Path(entry.path))
    return _finish(result, found)


def _finish(result: DiscoveryResult, found: set[Path]) -> DiscoveryResult:
    result.paths = sorted(found)
    return result
