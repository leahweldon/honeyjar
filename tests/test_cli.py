from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from honeyjar import __version__
from honeyjar.cli import app, resolve_home

COMMANDS = ["scan", "harden", "tripwire", "report"]

runner = CliRunner()


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in result.output
    for command in COMMANDS:
        assert command in result.output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"honeyjar {__version__}"


@pytest.mark.parametrize("command", COMMANDS)
def test_command_help_documents_home(command: str) -> None:
    result = runner.invoke(app, [command, "--help"])
    assert result.exit_code == 0
    assert "--home" in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_command_uses_explicit_home(command: str, fake_home: Path) -> None:
    result = runner.invoke(app, [command, "--home", str(fake_home)])
    assert result.exit_code == 0, result.output
    assert "not implemented yet" in result.output
    assert f"Target home: {fake_home.resolve()}" in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_command_reads_home_from_env(
    command: str, fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HONEYJAR_HOME", str(fake_home))
    result = runner.invoke(app, [command])
    assert result.exit_code == 0, result.output
    assert f"Target home: {fake_home.resolve()}" in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_command_defaults_to_user_home(command: str, sandbox_home: Path) -> None:
    result = runner.invoke(app, [command])
    assert result.exit_code == 0, result.output
    assert f"Target home: {sandbox_home.resolve()}" in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_command_rejects_missing_home(command: str, tmp_path: Path) -> None:
    result = runner.invoke(app, [command, "--home", str(tmp_path / "missing")])
    assert result.exit_code != 0


@pytest.mark.parametrize("command", COMMANDS)
def test_command_rejects_file_as_home(command: str, fake_home: Path) -> None:
    result = runner.invoke(app, [command, "--home", str(fake_home / ".npmrc")])
    assert result.exit_code != 0


def test_resolve_home(sandbox_home: Path, fake_home: Path) -> None:
    assert resolve_home(fake_home) == fake_home
    assert resolve_home(None) == sandbox_home.resolve()


def test_module_entry_point(fake_home: Path) -> None:
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "honeyjar", "scan", "--home", str(fake_home)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "not implemented yet" in result.stdout
