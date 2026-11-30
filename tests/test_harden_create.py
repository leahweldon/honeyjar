"""Creating user config for package managers that are installed but unconfigured."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar import harden as harden_mod
from honeyjar import keychain
from honeyjar.backup import Backups, list_runs
from honeyjar.cli import app
from honeyjar.detectors.base import ScanContext
from honeyjar.files import atomic_create
from honeyjar.harden import Kind, apply_actions, build_plan
from honeyjar.scanner import run_scan
from honeyjar.settings import CREATED_HEADER, TOOLS
from tests.helpers import column_cells, fake_tools

runner = CliRunner()
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


CURRENT = {"npm": "11.10.0", "pnpm": "11.0.0", "yarn": "", "bun": "1.3.0", "pip": "26.1",
           "pip3": "26.1", "uv": "0.9.17"}  # fmt: skip


@pytest.fixture
def bin_dir(tmp_path: Path) -> Path:
    return tmp_path / "bin"


def _installed(monkeypatch: pytest.MonkeyPatch, bin_dir: Path, *commands: str) -> None:
    """Install fake executables (current versions) for ``commands``."""
    find = fake_tools(bin_dir, {c: CURRENT[c] for c in commands})
    monkeypatch.setattr(harden_mod, "find_tools", find)


def _cli(*args: str, answers: str = "", width: str = "200") -> Result:
    return runner.invoke(app, list(args), input=answers, env={"COLUMNS": width})


def _plain(result: Result) -> str:
    return Text.from_ansi(result.output).plain


def _plan(home: Path, platform: str = "linux"):  # type: ignore[no-untyped-def]
    ctx = ScanContext.create(home)
    backups = Backups(home, ctx.key or b"", keychain.MemoryStore())
    return ctx, backups, build_plan(run_scan(ctx), ctx, backups.hash, platform=platform)


@pytest.fixture
def home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / ".config").mkdir(parents=True)
    return home.resolve()


def test_only_installed_tools_get_a_config(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "npm", "uv", "pip3")
    _, _, plan = _plan(home)
    created = [(a.path.relative_to(home).as_posix(), a.change) for a in plan.actions]
    assert created == [
        (".npmrc", "creates file with ignore-scripts=true, min-release-age=7"),
        (".config/pip/pip.conf", "creates file with [global] uploaded-prior-to = P7D"),
        (".config/uv/uv.toml", 'creates file with exclude-newer = "1 week"'),
    ]
    for action in plan.actions:
        assert action.kind is Kind.SETTINGS
        assert action.creates
        assert not action.needs_backup
        assert "is installed but has no user config" in action.reason
        assert action.note is not None


def test_nothing_created_when_no_tools_are_installed(home: Path) -> None:
    _, _, plan = _plan(home)
    assert plan.actions == []


def test_existing_config_is_edited_not_created(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "npm")
    (home / ".npmrc").write_text("registry=https://registry.npmjs.org/\n")
    _, _, plan = _plan(home)
    [action] = plan.actions
    assert not action.creates
    assert action.change.startswith("set ")


@pytest.mark.parametrize(
    ("platform", "pip_folder", "pnpm_path", "pip_path"),
    [
        ("linux", False, ".config/pnpm/config.yaml", ".config/pip/pip.conf"),
        ("darwin", False, "Library/Preferences/pnpm/config.yaml", ".config/pip/pip.conf"),
        ("darwin", True, "Library/Preferences/pnpm/config.yaml",
         "Library/Application Support/pip/pip.conf"),
    ],
)  # fmt: skip
def test_platform_specific_locations(
    home: Path,
    monkeypatch: pytest.MonkeyPatch,
    bin_dir: Path,
    platform: str,
    pip_folder: bool,
    pnpm_path: str,
    pip_path: str,
) -> None:
    _installed(monkeypatch, bin_dir, "pnpm", "pip")
    if pip_folder:
        (home / "Library/Application Support/pip").mkdir(parents=True)
    _, _, plan = _plan(home, platform)
    assert [a.path.relative_to(home).as_posix() for a in plan.actions] == [pnpm_path, pip_path]


def test_dry_run_creates_nothing_and_marks_creation(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "npm", "bun")
    result = _cli("harden", "--home", str(home))
    text = _plain(result)
    assert not (home / ".npmrc").exists()
    assert not (home / ".bunfig.toml").exists()
    assert column_cells(text, "Change", "Why", "#") == [
        "creates file with ignore-scripts=true, min-release-age=7",
        "creates file with [install] minimumReleaseAge = 604800",
    ]
    reversible = column_cells(text, "Reversible", None, "#")
    assert all(cell.startswith("yes, undo deletes") for cell in reversible)
    assert "npm-config: Trade-off:" in text


def test_apply_creates_and_undo_deletes(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "npm", "uv", "pnpm", "yarn", "bun", "pip")
    monkeypatch.setattr(
        keychain, "default_store", lambda _service=keychain.SERVICE: None
    )  # no backup needed
    before = sorted(p.relative_to(home).as_posix() for p in home.rglob("*"))
    applied = _plain(_cli("harden", "--home", str(home), "--apply", answers="a\n"))
    assert "No OS keychain" not in applied
    assert (
        "applied npm-config (~/.npmrc): created with ignore-scripts=true, min-release-age=7"
    ) in applied
    npmrc = home / ".npmrc"
    assert npmrc.read_text() == CREATED_HEADER + "ignore-scripts=true\nmin-release-age=7\n"
    assert npmrc.stat().st_mode & 0o777 == 0o600
    assert (home / ".config/pip").stat().st_mode & 0o777 == 0o700
    assert not (home / ".config/uv").exists()  # the user-level uv cutoff is opt-in
    pnpm = home / next(t for t in TOOLS if t.tool == "pnpm").create_path(home, sys.platform)
    assert pnpm.read_text().startswith(CREATED_HEADER)
    assert (home / ".yarnrc.yml").read_text() == CREATED_HEADER + "npmMinimalAgeGate: 1w\n"
    [run], _ = list_runs(home)
    assert all(e.created for e in run.entries)
    assert [e.created_dirs for e in run.entries if e.path == ".config/pip/pip.conf"] == [
        [".config/pip"]
    ]

    again = _plain(_cli("harden", "--home", str(home)))
    assert column_cells(again, "Status", None, "#") == ["opt-in: add with --only uv-config"]

    undone = _plain(_cli("undo", "--home", str(home)))
    assert "deleted ~/.npmrc, which honeyjar created" in undone
    assert "deleted ~/.config/pip/pip.conf, which honeyjar created" in undone
    after = sorted(
        p.relative_to(home).as_posix()
        for p in home.rglob("*")
        if not p.relative_to(home).as_posix().startswith(".honeyjar")
    )
    assert after == [p for p in before if not p.startswith(".honeyjar")]
    assert (home / ".config").is_dir()  # existed before; kept


def test_undo_keeps_a_created_file_that_was_edited(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "npm")
    _cli("harden", "--home", str(home), "--apply", answers="a\n")
    (home / ".npmrc").write_text("registry=https://example.com/\n")
    refused = _cli("undo", "--home", str(home))
    assert refused.exit_code == 1
    assert "changed since honeyjar created it; use --force" in _plain(refused)
    assert (home / ".npmrc").exists()
    assert _cli("undo", "--home", str(home), "--force").exit_code == 0
    assert not (home / ".npmrc").exists()


def test_created_folders_with_new_content_are_kept(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "uv")
    _cli("harden", "--home", str(home), "--apply", "--only", "uv-config", answers="y\n")
    (home / ".config/uv/other.toml").write_text("x = 1\n")
    _cli("undo", "--home", str(home))
    assert not (home / ".config/uv/uv.toml").exists()
    assert (home / ".config/uv/other.toml").exists()


def test_file_appearing_after_planning_is_skipped(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "npm")
    ctx, backups, plan = _plan(home)
    (home / ".npmrc").write_text("mine\n")
    outcome = apply_actions(plan.actions, ctx, backups)
    assert outcome.skipped == [(plan.actions[0], "already exists now; run honeyjar harden again")]
    assert (home / ".npmrc").read_text() == "mine\n"


def test_symlinked_parent_folder_is_skipped(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "uv")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (home / ".config").rmdir()
    (home / ".config").symlink_to(elsewhere)
    ctx, backups, plan = _plan(home)
    outcome = apply_actions(plan.actions, ctx, backups)
    assert outcome.skipped[0][1] == "~/.config is a symlink or not a folder"
    assert list(elsewhere.iterdir()) == []


def test_interrupted_create_can_be_undone(
    home: Path, monkeypatch: pytest.MonkeyPatch, bin_dir: Path
) -> None:
    _installed(monkeypatch, bin_dir, "uv")
    ctx, backups, plan = _plan(home)

    def crash(*_args: object, **_kwargs: object) -> None:
        raise OSError("power cut")

    monkeypatch.setattr(harden_mod, "atomic_create", crash)
    outcome = apply_actions(plan.actions, ctx, backups)
    assert outcome.skipped[0][1] == "OSError"
    assert outcome.run is not None
    assert (home / ".config/uv").is_dir()
    result = harden_mod.undo_run(outcome.run, home, backups)
    assert result.refused == []
    assert not (home / ".config/uv").exists()


# --- atomic_create ------------------------------------------------------------


def test_atomic_create(tmp_path: Path) -> None:
    target = tmp_path / "new.conf"
    atomic_create(target, b"a = 1\n", mode=0o640)
    assert target.read_bytes() == b"a = 1\n"
    assert target.stat().st_mode & 0o777 == 0o640
    with pytest.raises(FileExistsError):
        atomic_create(target, b"other\n")
    assert target.read_bytes() == b"a = 1\n"
    assert [p.name for p in tmp_path.iterdir()] == ["new.conf"]


def test_atomic_create_without_hard_links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_links(*_args: object) -> None:
        raise OSError("operation not supported")

    monkeypatch.setattr(os, "link", no_links)
    target = tmp_path / "new.conf"
    atomic_create(target, b"a = 1\n")
    assert target.read_bytes() == b"a = 1\n"
    assert target.stat().st_mode & 0o777 == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["new.conf"]
