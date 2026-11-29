"""Command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from honeyjar import __version__
from honeyjar.detectors.base import ScanContext
from honeyjar.discovery import DEFAULT_MAX_DEPTH, DiscoveryLimits
from honeyjar.models import Risk, home_label
from honeyjar.output import render_json, render_table
from honeyjar.scanner import run_scan, source_titles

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
        show_default=False,
    ),
]


def resolve_home(home: Path | None) -> Path:
    """The explicit home if given, else the current user's home, resolved."""
    return (home if home is not None else Path.home()).resolve()


def display_home(home: Path | None) -> str:
    """The home as shown in output: never the user's own absolute home path."""
    resolved = resolve_home(home)
    return home_label(home, resolved, Path.home().resolve())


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


def _not_implemented(command: str, home: Path | None) -> None:
    console.print(f"[bold]honeyjar {command}[/bold] is not implemented yet.")
    console.print(f"Target home: {escape(display_home(home))}")


RootOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--root",
        help="Directory to search for .env files. Repeatable. Defaults to the home directory.",
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
        show_default=False,
    ),
]


@app.command()
def scan(
    home: HomeOption = None,
    roots: RootOption = None,
    max_depth: Annotated[
        int, typer.Option("--max-depth", min=0, help="How deep to search roots for .env files.")
    ] = DEFAULT_MAX_DEPTH,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON instead of a table.")
    ] = False,
    min_risk: Annotated[
        Risk,
        typer.Option("--min-risk", case_sensitive=False, help="Hide findings below this level."),
    ] = Risk.LOW,
) -> None:
    """Find plaintext credentials where supply-chain malware looks for them.

    Exits with status 1 if any critical finding exists, for use in CI.
    """
    ctx = ScanContext.create(
        resolve_home(home),
        roots=roots,
        limits=DiscoveryLimits(max_depth=max_depth),
        typed_home=home,
    )
    result = run_scan(ctx)
    if json_output:
        sys.stdout.write(render_json(result, min_risk=min_risk) + "\n")
    else:
        render_table(result, console, min_risk=min_risk, titles=source_titles())
    if result.has_critical:
        raise typer.Exit(code=1)


@app.command()
def harden(home: HomeOption = None) -> None:
    """Move credentials to the OS keychain and apply safer package-manager settings."""
    _not_implemented("harden", home)


@app.command()
def tripwire(home: HomeOption = None) -> None:
    """Plant decoy credentials that raise an alert when read."""
    _not_implemented("tripwire", home)


@app.command()
def report(home: HomeOption = None) -> None:
    """Show a credential-hygiene score for the home directory."""
    _not_implemented("report", home)
