"""Command-line interface."""

from __future__ import annotations

import os
import subprocess
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from honeyjar import __version__, keychain, snapshots
from honeyjar.detectors.base import ScanContext
from honeyjar.diff import SnapshotDiff, compare
from honeyjar.discovery import DEFAULT_MAX_DEPTH, DiscoveryLimits
from honeyjar.files import write_private
from honeyjar.harden_cli import list_and_prune, run_harden, run_undo
from honeyjar.html_report import render_html
from honeyjar.keys import FingerprintKeyError, key_path, load_or_create_key
from honeyjar.models import PathView, Risk, ScanResult, home_label
from honeyjar.output import render_json, render_table
from honeyjar.report import LOCATIONS_WARNING, build_report, render_markdown, render_terminal
from honeyjar.scanner import run_scan, source_titles
from honeyjar.vault import Vault, VaultError, check_env, check_name, env_name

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
err_console = Console(stderr=True, soft_wrap=True)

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
    return display_path(home, resolve_home(home))


def display_path(typed: Path | None, resolved: Path) -> str:
    """A path as typed if relative, else with the real home replaced by ``~``."""
    return home_label(typed, resolved, Path.home().resolve())


def _fail(message: str) -> typer.Exit:
    err_console.print(f"[red]Error:[/red] {escape(message)}")
    return typer.Exit(code=2)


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


MaxDepthOption = Annotated[
    int, typer.Option("--max-depth", min=0, help="How deep to search roots for .env files.")
]


def _context(home: Path | None, roots: list[Path] | None, max_depth: int) -> ScanContext:
    resolved = resolve_home(home)
    try:
        key, created = load_or_create_key(resolved)
    except FingerprintKeyError as exc:
        raise _fail(f"fingerprint key: {exc}") from None
    ctx = ScanContext.create(
        resolved,
        roots=roots,
        limits=DiscoveryLimits(max_depth=max_depth),
        typed_home=home,
        key=key,
    )
    if created:
        shown = PathView(resolved, ctx.real_home).show(key_path(resolved))
        err_console.print(
            f"Created fingerprint key {escape(shown)} (owner-only). Keep it private; "
            "fingerprints on this machine depend on it."
        )
    return ctx


def _scan(home: Path | None, roots: list[Path] | None, max_depth: int) -> ScanResult:
    return run_scan(_context(home, roots, max_depth))


@app.command()
def scan(
    home: HomeOption = None,
    roots: RootOption = None,
    max_depth: MaxDepthOption = DEFAULT_MAX_DEPTH,
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable JSON instead of a table.")
    ] = False,
    min_risk: Annotated[
        Risk,
        typer.Option("--min-risk", case_sensitive=False, help="Hide findings below this level."),
    ] = Risk.LOW,
    save: Annotated[
        bool,
        typer.Option(
            "--save",
            help="Store a metadata-only snapshot under <home>/.honeyjar/snapshots/ for reports.",
        ),
    ] = False,
) -> None:
    """Find plaintext credentials where supply-chain malware looks for them.

    Exits with status 1 if any critical finding exists, for use in CI.
    """
    result = _scan(home, roots, max_depth)
    if json_output:
        sys.stdout.write(render_json(result, min_risk=min_risk) + "\n")
    else:
        render_table(result, console, min_risk=min_risk, titles=source_titles())
    if save:
        try:
            snapshot, path = snapshots.save(result)
        except (OSError, snapshots.SnapshotError) as exc:
            raise _fail(f"could not save snapshot ({exc})") from None
        err_console.print(
            f"Saved snapshot [bold]{snapshot.id}[/bold] to {escape(result.view.show(path))}"
        )
    if result.has_critical:
        raise typer.Exit(code=1)


def _ask(question: str) -> str:
    try:
        return str(typer.prompt(question, default="n", show_default=False))
    except typer.Abort:
        return "q"


@app.command()
def harden(
    home: HomeOption = None,
    roots: RootOption = None,
    max_depth: MaxDepthOption = DEFAULT_MAX_DEPTH,
    apply: Annotated[
        bool, typer.Option("--apply", help="Make the changes, asking before each one.")
    ] = False,
    only: Annotated[
        str | None,
        typer.Option("--only", help="Only these actions, e.g. 1,3-5.", show_default=False),
    ] = None,
) -> None:
    """Tighten permissions, package-manager settings and shell history.

    Without --apply this is a dry run that only prints the plan. Every applied
    change can be reverted with `honeyjar undo`.
    """
    ctx = _context(home, roots, max_depth)
    code = run_harden(
        ctx,
        run_scan(ctx),
        apply=apply,
        only=only,
        console=console,
        err_console=err_console,
        ask=_ask,
    )
    raise typer.Exit(code=code)


@app.command()
def undo(
    run_id: Annotated[
        str | None,
        typer.Argument(
            help="Run to undo (ID or unique prefix). Default: the latest run.", show_default=False
        ),
    ] = None,
    home: HomeOption = None,
    list_flag: Annotated[
        bool, typer.Option("--list", help="List runs and offer to delete old backups.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Restore files even if they changed since.")
    ] = False,
) -> None:
    """Restore the files changed by a `honeyjar harden --apply` run."""
    ctx = _context(home, None, DEFAULT_MAX_DEPTH)
    if list_flag:
        code = list_and_prune(ctx, console, lambda q: typer.confirm(q, default=False))
    else:
        code = run_undo(ctx, run_id, force=force, console=console)
    raise typer.Exit(code=code)


vault_app = typer.Typer(
    help="Secrets kept in the OS keychain, for use with `honeyjar exec`.",
    no_args_is_help=True,
)
app.add_typer(vault_app, name="vault")


def _vault(home: Path | None) -> Vault:
    return Vault(resolve_home(home), keychain.default_store(keychain.VAULT_SERVICE))


def _read_secret() -> str:
    """The secret from a hidden prompt, or from stdin when it is not a terminal."""
    if sys.stdin.isatty():
        return str(typer.prompt("Secret", hide_input=True, confirmation_prompt=True))
    value = sys.stdin.read()
    return value[:-1] if value.endswith("\n") else value


@vault_app.command("store")
def vault_store(
    name: Annotated[str, typer.Argument(help="Name, e.g. npm or openai-api-key.")],
    home: HomeOption = None,
    replace: Annotated[bool, typer.Option("--replace", help="Overwrite an existing item.")] = False,
) -> None:
    """Store a secret. It is read from a hidden prompt or stdin, never from arguments."""
    vault = _vault(home)
    try:
        check_name(name)
        if vault.has(name) and not replace:
            raise VaultError(f"{name} already exists; use --replace to overwrite it")
        vault.put(name, _read_secret(), replace=replace)
    except VaultError as exc:
        raise _fail(str(exc)) from None
    console.print(
        f"Stored {escape(name)} in the vault. Use it with "
        f"`honeyjar exec --secret {escape(name)} -- <command>`."
    )


@vault_app.command("list")
def vault_list(home: HomeOption = None) -> None:
    """List vault items: names and creation dates, never values."""
    try:
        items = _vault(home).items()
    except VaultError as exc:
        raise _fail(str(exc)) from None
    if not items:
        console.print("The vault is empty. Add a secret with `honeyjar vault store <name>`.")
        return
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
    for column in ("Name", "Created (UTC)", "Environment variable"):
        table.add_column(column)
    for item in items:
        table.add_row(item.name, f"{item.created:%Y-%m-%d %H:%M}", env_name(item.name))
    console.print(table)


@vault_app.command("rm")
def vault_rm(name: str, home: HomeOption = None) -> None:
    """Delete a secret from the vault."""
    try:
        _vault(home).remove(name)
    except VaultError as exc:
        raise _fail(str(exc)) from None
    console.print(f"Removed {escape(name)} from the vault.")


@app.command(
    "exec",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def exec_command(
    ctx: typer.Context,
    secrets: Annotated[
        list[str],
        typer.Option(
            "--secret",
            help="Vault item to pass, as NAME or NAME=ENV_VAR. Repeatable.",
            show_default=False,
        ),
    ],
    home: HomeOption = None,
) -> None:
    """Run a command with vault secrets in its environment only.

    Usage: honeyjar exec --secret npm=NPM_TOKEN -- npm publish

    The secrets are set only in the command's environment, and nothing is
    printed or written. Programs the command starts (install scripts, for
    example) inherit them too, so wrap specific commands, not every install.
    """
    command = list(ctx.args)
    if not command:
        raise _fail("no command given; put it after --, e.g. -- npm publish")
    vault = _vault(home)
    env = dict(os.environ)
    try:
        for spec in secrets:
            name, _, var = spec.partition("=")
            env[check_env(var or env_name(check_name(name)))] = vault.get(name)
    except VaultError as exc:
        raise _fail(str(exc)) from None
    try:
        completed = subprocess.run(command, env=env, check=False)  # noqa: S603 - user's command
    except FileNotFoundError:
        err_console.print(f"[red]Error:[/red] command not found: {escape(command[0])}")
        raise typer.Exit(code=127) from None
    except PermissionError:
        err_console.print(f"[red]Error:[/red] cannot run {escape(command[0])}")
        raise typer.Exit(code=126) from None
    raise typer.Exit(code=completed.returncode)


@app.command()
def tripwire(home: HomeOption = None) -> None:
    """Plant decoy credentials that raise an alert when read."""
    _not_implemented("tripwire", home)


class ReportFormat(StrEnum):
    TERMINAL = "terminal"
    MARKDOWN = "markdown"


def _list_snapshots(found: list[snapshots.Snapshot], location: str) -> None:
    if not found:
        console.print(f"No snapshots in {escape(location)}. Run `honeyjar scan --save`.")
        return
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
    for column in ("ID", "Created (UTC)", "Score", "Grade", "Findings"):
        table.add_column(column, justify="right" if column in {"Score", "Findings"} else "left")
    for snap in found:
        table.add_row(
            snap.id,
            f"{snap.created_at:%Y-%m-%d %H:%M:%S}",
            str(snap.score),
            snap.grade,
            str(len(snap.findings)),
        )
    console.print(f"Snapshots in {escape(location)}")
    console.print(table)


def _select_diff(
    found: list[snapshots.Snapshot], compare_flag: bool, ids: list[str], warnings: list[str]
) -> SnapshotDiff | None:
    try:
        return _pick_diff(found, compare_flag, ids)
    except snapshots.KeyMismatchError as exc:
        if compare_flag:
            raise _fail(str(exc)) from None
        warnings.append(f"no before/after comparison: {exc}")
        return None


def _pick_diff(
    found: list[snapshots.Snapshot], compare_flag: bool, ids: list[str]
) -> SnapshotDiff | None:
    if ids and not compare_flag:
        raise _fail("snapshot IDs are only used with --compare")
    if ids:
        if len(ids) != 2:
            raise _fail("--compare takes no IDs or exactly two: OLD NEW")
        try:
            before, after = (snapshots.find(found, ref) for ref in ids)
        except snapshots.SnapshotError as exc:
            raise _fail(str(exc)) from None
        return compare(before, after)
    if len(found) >= 2:
        return compare(found[-2], found[-1])
    if compare_flag:
        raise _fail("--compare needs two snapshots; run `honeyjar scan --save` before and after")
    return None


@app.command()
def report(
    snapshot_ids: Annotated[
        list[str] | None,
        typer.Argument(
            help="With --compare: OLD and NEW snapshot IDs (or unique prefixes).",
            show_default=False,
        ),
    ] = None,
    home: HomeOption = None,
    roots: RootOption = None,
    max_depth: MaxDepthOption = DEFAULT_MAX_DEPTH,
    compare_flag: Annotated[
        bool,
        typer.Option(
            "--compare",
            help="Compare the latest snapshot with the previous one, or two given IDs.",
        ),
    ] = False,
    list_flag: Annotated[bool, typer.Option("--list", help="List saved snapshots.")] = False,
    html: Annotated[
        Path | None,
        typer.Option(
            "--html",
            help="Also write a self-contained HTML report to this file (mode 0600).",
            dir_okay=False,
            show_default=False,
        ),
    ] = None,
    output_format: Annotated[
        ReportFormat,
        typer.Option("--format", case_sensitive=False, help="Output printed to the terminal."),
    ] = ReportFormat.TERMINAL,
) -> None:
    """Score credential hygiene and compare snapshots.

    Runs a fresh scan for the score and findings. When two or more snapshots
    exist (see `honeyjar scan --save`), the latest two are compared.
    """
    resolved = resolve_home(home)
    found, warnings = snapshots.load_all(resolved)
    if list_flag:
        view = PathView(resolved, Path.home().resolve())
        location = view.show(snapshots.snapshot_dir(resolved))
        _list_snapshots(found, location)
        for warning in warnings:
            err_console.print(f"[yellow]Warning:[/yellow] {escape(warning)}")
        return
    extra: list[str] = [f"snapshot {w}" for w in warnings]
    diff = _select_diff(found, compare_flag, snapshot_ids or [], extra)
    result = _scan(home, roots, max_depth)
    built = build_report(
        result,
        source_titles(),
        diff=diff,
        extra_warnings=tuple(extra),
    )
    if output_format is ReportFormat.MARKDOWN:
        sys.stdout.write(render_markdown(built))
    else:
        render_terminal(built, console)
    if html is not None:
        try:
            write_private(html, render_html(built))
        except OSError as exc:
            raise _fail(f"could not write {html} ({type(exc).__name__})") from None
        shown = display_path(html, html.resolve())
        err_console.print(f"Wrote HTML report to {escape(shown)} (owner-only permissions).")
        err_console.print(f"[yellow]Note:[/yellow] {escape(LOCATIONS_WARNING)}")
