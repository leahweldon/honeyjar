"""Command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from honeyjar import __version__

app = typer.Typer(
    name="honeyjar",
    help=(
        "Find, harden and booby-trap plaintext developer credentials. "
        "Local-only: nothing leaves this machine and secret values are always redacted."
    ),
    no_args_is_help=True,
    add_completion=False,
)
console = Console(soft_wrap=True)

HomeOption = Annotated[
    Path | None,
    typer.Option(
        "--home",
        envvar="HONEYJAR_HOME",
        help="Home directory to operate on. Defaults to your real home directory.",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
        show_default=False,
    ),
]


def resolve_home(home: Path | None) -> Path:
    """The explicit home if given, else the current user's home."""
    return home if home is not None else Path.home().resolve()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"honeyjar {__version__}")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Find, harden and booby-trap plaintext developer credentials."""


def _not_implemented(command: str, home: Path) -> None:
    console.print(f"[bold]honeyjar {command}[/bold] is not implemented yet.")
    console.print(f"Target home: {escape(str(home))}")


@app.command()
def scan(home: HomeOption = None) -> None:
    """Find plaintext credentials where supply-chain malware looks for them."""
    _not_implemented("scan", resolve_home(home))


@app.command()
def harden(home: HomeOption = None) -> None:
    """Move credentials to the OS keychain and apply safer package-manager settings."""
    _not_implemented("harden", resolve_home(home))


@app.command()
def tripwire(home: HomeOption = None) -> None:
    """Plant decoy credentials that raise an alert when read."""
    _not_implemented("tripwire", resolve_home(home))


@app.command()
def report(home: HomeOption = None) -> None:
    """Show a credential-hygiene score for the home directory."""
    _not_implemented("report", resolve_home(home))
