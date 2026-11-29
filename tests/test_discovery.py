from __future__ import annotations

import itertools
import os
from pathlib import Path

import pytest

from honeyjar.detectors.base import DiscoveryLimits
from honeyjar.discovery import find_dotenv_files


def _touch(root: Path, *rels: str) -> None:
    for rel in rels:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("X=1\n")


def _rel(root: Path, paths: list[Path]) -> list[str]:
    return [p.relative_to(root).as_posix() for p in paths]


def test_finds_dotenv_variants(tmp_path: Path) -> None:
    _touch(tmp_path, "a/.env", "a/.env.local", "b/c/.env.production", "a/env", "a/.envrc", "x.env")
    result = find_dotenv_files([tmp_path], DiscoveryLimits())
    assert _rel(tmp_path, result.paths) == ["a/.env", "a/.env.local", "b/c/.env.production"]
    assert result.stopped is None


def test_skips_bulk_and_hidden_dirs(tmp_path: Path) -> None:
    _touch(
        tmp_path,
        "app/node_modules/pkg/.env",
        "app/.git/.env",
        "app/.venv/.env",
        "app/venv/.env",
        "app/__pycache__/.env",
        ".cache/x/.env",
        "Library/App/.env",
        "app/.env",
    )
    result = find_dotenv_files([tmp_path], DiscoveryLimits())
    assert _rel(tmp_path, result.paths) == ["app/.env"]


def test_root_itself_may_be_hidden(tmp_path: Path) -> None:
    _touch(tmp_path, ".proj/.env")
    result = find_dotenv_files([tmp_path / ".proj"], DiscoveryLimits())
    assert _rel(tmp_path, result.paths) == [".proj/.env"]


def test_max_depth(tmp_path: Path) -> None:
    _touch(tmp_path, ".env", "1/.env", "1/2/.env", "1/2/3/.env")
    result = find_dotenv_files([tmp_path], DiscoveryLimits(max_depth=2))
    assert _rel(tmp_path, result.paths) == [".env", "1/.env", "1/2/.env"]


def test_entry_limit_stops_walk(tmp_path: Path) -> None:
    _touch(tmp_path, *(f"d{i}/.env" for i in range(10)))
    result = find_dotenv_files([tmp_path], DiscoveryLimits(max_entries=5))
    assert result.stopped == "limit of 5 entries reached"
    assert len(result.paths) < 10


def test_time_limit_stops_walk(tmp_path: Path) -> None:
    _touch(tmp_path, "a/.env", "b/.env")
    ticks = itertools.count(0.0, 1.0)
    result = find_dotenv_files(
        [tmp_path], DiscoveryLimits(time_limit=1.5), clock=lambda: next(ticks)
    )
    assert result.stopped == "time limit of 1.5s reached"


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_symlinks_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _touch(outside, ".env", "deep/.env")
    root = tmp_path / "root"
    root.mkdir()
    (root / "linkdir").symlink_to(outside / "deep")
    (root / ".env").symlink_to(outside / ".env")
    assert find_dotenv_files([root], DiscoveryLimits()).paths == []


def test_overlapping_roots_deduplicate(tmp_path: Path) -> None:
    _touch(tmp_path, "a/.env")
    result = find_dotenv_files([tmp_path, tmp_path / "a"], DiscoveryLimits())
    assert _rel(tmp_path, result.paths) == ["a/.env"]


def test_missing_root_is_ignored(tmp_path: Path) -> None:
    assert find_dotenv_files([tmp_path / "nope"], DiscoveryLimits()).paths == []
