from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar import __version__
from honeyjar.cli import app, resolve_home

COMMANDS = ["scan", "harden", "tripwire", "report"]
STUBS = ["harden", "tripwire", "report"]

runner = CliRunner()


def output(result: Result) -> str:
    """Output without ANSI styling, which Typer forces in CI."""
    return Text.from_ansi(result.output).plain


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in output(result)
    for command in COMMANDS:
        assert command in output(result)


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert output(result).strip() == f"honeyjar {__version__}"


@pytest.mark.parametrize("command", COMMANDS)
def test_command_help_documents_home(command: str) -> None:
    result = runner.invoke(app, [command, "--help"])
    assert result.exit_code == 0
    assert "--home" in output(result)


@pytest.mark.parametrize("command", STUBS)
def test_command_uses_explicit_home(command: str, fake_home: Path) -> None:
    result = runner.invoke(app, [command, "--home", str(fake_home)])
    assert result.exit_code == 0, output(result)
    assert "not implemented yet" in output(result)
    assert f"Target home: {fake_home.resolve()}" in output(result)  # outside the real home


@pytest.mark.parametrize("command", STUBS)
def test_command_reads_home_from_env(
    command: str, fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HONEYJAR_HOME", str(fake_home))
    result = runner.invoke(app, [command])
    assert result.exit_code == 0, output(result)
    assert f"Target home: {fake_home.resolve()}" in output(result)  # outside the real home


@pytest.mark.parametrize("command", STUBS)
def test_command_defaults_to_user_home(command: str, sandbox_home: Path) -> None:
    result = runner.invoke(app, [command])
    assert result.exit_code == 0, output(result)
    assert "Target home: ~\n" in output(result)
    assert str(sandbox_home) not in output(result)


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
        [sys.executable, "-m", "honeyjar", "report", "--home", str(fake_home)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "not implemented yet" in result.stdout
