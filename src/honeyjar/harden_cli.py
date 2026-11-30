"""Console side of ``honeyjar harden`` and ``honeyjar undo``."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from honeyjar import keychain, snapshots
from honeyjar.backup import RETENTION_DAYS, BackupError, Backups, Run, delete_run, list_runs
from honeyjar.detectors.base import ScanContext
from honeyjar.diff import compare
from honeyjar.harden import (
    Action,
    Plan,
    apply_actions,
    build_plan,
    select,
    undo_message,
    undo_run,
)
from honeyjar.models import PathView, ScanResult
from honeyjar.scanner import run_scan

Ask = Callable[[str], str]

NO_KEYCHAIN = (
    "No OS keychain is available (macOS Keychain through `security`, or the Linux Secret "
    "Service through `secret-tool` with a D-Bus session). honeyjar keeps backup keys only "
    "in the keychain, so it will not change file contents without one."
)


def render_plan(
    plan: Plan, view: PathView, console: Console, selected: Sequence[Action] | None = None
) -> None:
    """Print the plan. With ``selected``, unselected actions are marked as skipped."""
    chosen = {a.id for a in (plan.actions if selected is None else selected)}
    show_status = len(chosen) < len(plan.actions)
    if plan.actions:
        table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
        table.add_column("#", justify="right", no_wrap=True)
        # IDs, paths and changes wrap; they are never cut short with an ellipsis.
        for column in ("ID", "File", "Change", "Why"):
            table.add_column(column, overflow="fold")
        table.add_column("Reversible", overflow="fold")
        if show_status:
            table.add_column("Status", overflow="fold")
        for action in plan.actions:
            row: list[str | Text] = [
                str(action.id),
                Text(action.key, style="bold"),
                Text(view.show(action.path)),
                Text(action.change),
                Text(action.reason),
                _reversible(action),
            ]
            if show_status:
                row.append(_status(action, action.id in chosen))
            table.add_row(*row)
        console.print(Text("Plan", style="bold"))
        console.print(table)
        noted = [a for a in plan.actions if a.note]
        if noted:
            console.print(Text("\nTrade-offs and how to opt back in", style="bold"))
            for action in noted:
                console.print(Text.assemble("  ", (action.key, "bold"), f": {action.note}"))
    else:
        console.print("Nothing to change: permissions, settings and history are already in order.")
    if plan.advice:
        console.print(Text("\nAdvice (not automated)", style="bold"))
        for item in plan.advice:
            console.print(Text.assemble("  ", (item.title, "bold"), f": {item.text}"))


def _status(action: Action, chosen: bool) -> Text:
    if chosen:
        return Text("selected")
    if action.opt_in_only:
        return Text(f"opt-in: add with --only {action.key}", style="yellow")
    return Text("skipped (not selected)", style="dim")


def label(action: Action, view: PathView) -> str:
    """The action's ID, plus its file when the ID does not already name it."""
    shown = view.show(action.path)
    return action.key if shown in action.key else f"{action.key} ({shown})"


def _reversible(action: Action) -> str:
    if action.creates:
        return "yes, undo deletes it"
    return "yes, backed up" if action.needs_backup else "yes"


def confirm(actions: Sequence[Action], view: PathView, ask: Ask) -> list[Action]:
    """Ask about each action: y(es), n(o), a(ll remaining), q(uit, keep earlier answers)."""
    chosen: list[Action] = []
    for position, action in enumerate(actions):
        while True:
            answer = (
                ask(
                    f"Apply {label(action, view)} (#{action.id}): "
                    f"{action.change}? [y]es/[n]o/[a]ll/[q]uit"
                )
                .strip()
                .lower()[:1]
            )
            if answer in {"y", "n", "a", "q"}:
                break
        if answer == "y":
            chosen.append(action)
        elif answer == "a":
            return chosen + list(actions[position:])
        elif answer == "q":
            return chosen
    return chosen


def run_harden(
    ctx: ScanContext,
    result: ScanResult,
    *,
    apply: bool,
    only: str | None,
    console: Console,
    err_console: Console,
    ask: Ask,
) -> int:
    view = PathView(ctx.home, ctx.real_home)
    store = keychain.default_store()
    backups = Backups(ctx.home, ctx.key or b"", store)
    plan = build_plan(result, ctx, backups.hash)
    try:
        selected = select(plan.actions, only)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        return 2
    console.print(Text(f"Hardening plan for {result.home_label}", style="dim"))
    render_plan(plan, view, console, selected)
    if not apply:
        console.print(
            "\nDry run: nothing was changed. Apply with `honeyjar harden --apply` "
            "(choose actions with `--only` and their IDs or numbers, e.g. "
            "`--only npm-config,perm:~/.ssh`)."
        )
        return 0
    if not selected:
        console.print("\nNothing to apply.")
        return 0
    if store is None and any(a.needs_backup for a in selected):
        refused = [a for a in selected if a.needs_backup]
        selected = [a for a in selected if not a.needs_backup]
        err_console.print(
            f"[yellow]{NO_KEYCHAIN}[/yellow] Skipping "
            + ", ".join(a.key for a in refused)
            + ". Permission changes need no backup and can still be applied."
        )
    chosen = confirm(selected, view, ask)
    if not chosen:
        console.print("Nothing applied.")
        return 0

    before, _ = snapshots.save(result)
    outcome = apply_actions(chosen, ctx, backups)
    after_result = run_scan(ctx)
    after, _ = snapshots.save(after_result)

    for action, done in outcome.applied:
        console.print(Text(f"  applied {label(action, view)}: {done}"))
    for action, reason in outcome.skipped:
        console.print(Text(f"  skipped {label(action, view)}: {reason}", style="yellow"))
    if outcome.run is not None:
        console.print(
            f"\nApplied {len(outcome.applied)} of {len(chosen)} actions in run "
            f"[bold]{outcome.run.id}[/bold]. Undo with `honeyjar undo {outcome.run.id}`."
        )
    console.print(score_summary(before, after))
    _hint_old_runs(ctx, console)
    return 0 if not outcome.skipped else 1


def score_summary(before: snapshots.Snapshot, after: snapshots.Snapshot) -> str:
    """The score change, or why there is none when no finding changed."""
    diff = compare(before, after)
    if not (diff.fixed or diff.new or diff.risk_changed):
        return (
            f"Findings unchanged, so the score stays at {after.score}: package-manager "
            "settings reduce future risk but do not remove existing credentials "
            "(see docs/scoring.md). "
            f"Snapshots {before.id} (before) and {after.id} (after)."
        )
    change = after.score - before.score
    delta = f"+{change}" if change > 0 else str(change) if change < 0 else "±0"
    return (
        f"Score {before.score} → {after.score} ({delta}). "
        f"Snapshots {before.id} (before) and {after.id} (after)."
    )


def _hint_old_runs(ctx: ScanContext, console: Console) -> None:
    runs, _ = list_runs(ctx.home)
    old = [r for r in runs if r.is_older_than(RETENTION_DAYS, datetime.now(UTC))]
    if old:
        console.print(
            f"{len(old)} backup run(s) are older than {RETENTION_DAYS} days; "
            "review or delete them with `honeyjar undo --list`."
        )


def _find_run(runs: list[Run], ref: str | None) -> Run:
    if ref is None:
        active = [r for r in runs if r.status != "undone"]
        if not active:
            raise BackupError("no run to undo")
        return active[-1]
    exact = [r for r in runs if r.id == ref]
    matches = exact or [r for r in runs if r.id.startswith(ref)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise BackupError(f"no run matches {ref!r}")
    raise BackupError(f"{ref!r} matches {len(matches)} runs; use more of the ID")


def list_and_prune(
    ctx: ScanContext, console: Console, confirm_delete: Callable[[str], bool]
) -> int:
    runs, warnings = list_runs(ctx.home)
    for warning in warnings:
        console.print(Text(f"Warning: {warning}", style="yellow"))
    if not runs:
        console.print("No hardening runs yet.")
        return 0
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
    for column in ("Run", "Created (UTC)", "Changes", "Status"):
        table.add_column(column)
    now = datetime.now(UTC)
    for run in runs:
        age = " (older than 30 days)" if run.is_older_than(RETENTION_DAYS, now) else ""
        table.add_row(run.id, f"{run.created_at:%Y-%m-%d %H:%M:%S}", str(len(run.entries)),
                      run.status + age)  # fmt: skip
    console.print(table)
    old = [r for r in runs if r.is_older_than(RETENTION_DAYS, now)]
    if old and confirm_delete(
        f"Delete {len(old)} backup run(s) older than {RETENTION_DAYS} days, with their "
        "encrypted backups and keychain keys? They can no longer be undone."
    ):
        store = keychain.default_store()
        for run in old:
            try:
                delete_run(run, store)
                console.print(f"Deleted {run.id}.")
            except (OSError, BackupError) as exc:
                console.print(Text(f"Could not delete {run.id}: {exc}", style="yellow"))
    return 0


def run_undo(ctx: ScanContext, ref: str | None, *, force: bool, console: Console) -> int:
    runs, _ = list_runs(ctx.home)
    try:
        run = _find_run(runs, ref)
    except BackupError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 2
    if run.status == "undone":
        console.print(f"Run {run.id} was already undone.")
        return 0
    store = keychain.default_store()
    if run.needs_key and store is None:
        console.print(f"[red]Error:[/red] {NO_KEYCHAIN}")
        return 2
    backups = Backups(ctx.home, ctx.key or b"", store)
    outcome = undo_run(run, ctx.home, backups, force=force)
    for entry in outcome.restored:
        console.print(Text(f"  {undo_message(entry)}"))
    for entry, reason in outcome.refused:
        console.print(Text(f"  not restored ~/{entry.path}: {reason}", style="yellow"))
    if outcome.refused:
        console.print(f"Run {run.id} is partly undone.")
        return 1
    console.print(f"Run {run.id} undone.")
    return 0
