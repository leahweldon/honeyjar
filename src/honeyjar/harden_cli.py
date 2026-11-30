"""Console side of ``honeyjar harden`` and ``honeyjar undo``."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from rich import box
from rich.cells import cell_len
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
    is_tripwire_run,
    select,
    undo_message,
    undo_run,
)
from honeyjar.models import PathView, ScanResult
from honeyjar.scanner import run_scan
from honeyjar.vault import Vault

Ask = Callable[[str], str]

NO_KEYCHAIN = (
    "No OS keychain is available (macOS Keychain through `security`, or the Linux Secret "
    "Service through `secret-tool` with a D-Bus session). honeyjar keeps backup keys only "
    "in the keychain, so it will not change file contents without one."
)


#: Narrowest the Change and Why columns may get; they wrap at spaces.
PROSE_MIN = 16
#: Narrowest the Reversible and Status columns may get.
LABEL_MIN = 12
_GAP = 2  # space between table columns


def table_width_needed(actions: Sequence[Action], view: PathView, show_status: bool) -> int:
    """Terminal width the plan table needs to keep every ID and path on one line."""
    widths = [
        max(cell_len(str(a.id)) for a in actions),
        max(max(cell_len(a.key) for a in actions), len("ID")),
        max(max(cell_len(view.show(a.path)) for a in actions), len("File")),
        PROSE_MIN,
        PROSE_MIN,
        LABEL_MIN,
    ]
    if show_status:
        # "opt-in: add with --only <ID>" keeps the ID whole
        widths.append(max([LABEL_MIN, *(cell_len(a.key) for a in actions if a.opt_in_only)]))
    return sum(widths) + _GAP * (len(widths) - 1)


def render_plan(
    plan: Plan, view: PathView, console: Console, selected: Sequence[Action] | None = None
) -> None:
    """Print the plan. With ``selected``, unselected actions are marked as skipped.

    A table on terminals wide enough to keep every ID and path whole; otherwise
    one block per action, with each field on its own line.
    """
    chosen = {a.id for a in (plan.actions if selected is None else selected)}
    show_status = len(chosen) < len(plan.actions)
    if plan.actions:
        console.print(Text("Plan", style="bold"))
        if console.width >= table_width_needed(plan.actions, view, show_status):
            _plan_table(plan.actions, view, console, chosen, show_status)
        else:
            _plan_blocks(plan.actions, view, console, chosen, show_status)
        noted = [a for a in plan.actions if a.note]
        if noted:
            console.print(Text("\nTrade-offs and how to opt back in", style="bold"))
            for action in noted:
                console.print(Text.assemble("  ", (action.key, "bold"), f": {action.note}"))
    else:
        console.print("Nothing to change: permissions, settings and history are already in order.")
    if plan.in_place:
        console.print(Text("\nAlready in place", style="bold"))
        for done in plan.in_place:
            console.print(Text.assemble("  ", (done.key, "bold"), f": {done.text}"))
    if plan.advice:
        console.print(Text("\nAdvice (not automated)", style="bold"))
        for item in plan.advice:
            console.print(Text.assemble("  ", (item.title, "bold"), f": {item.text}"))


def _plan_table(
    actions: Sequence[Action],
    view: PathView,
    console: Console,
    chosen: set[int],
    show_status: bool,
) -> None:
    table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
    table.add_column("#", justify="right", no_wrap=True)
    # IDs and paths never wrap: the table is used only when they fit.
    table.add_column("ID", no_wrap=True)
    table.add_column("File", no_wrap=True)
    table.add_column("Change", min_width=PROSE_MIN, ratio=1)
    table.add_column("Why", min_width=PROSE_MIN, ratio=1)
    table.add_column("Reversible", min_width=LABEL_MIN)
    if show_status:
        table.add_column("Status", min_width=LABEL_MIN)
    for action in actions:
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
    console.print(table)


def _plan_blocks(
    actions: Sequence[Action],
    view: PathView,
    console: Console,
    chosen: set[int],
    show_status: bool,
) -> None:
    """One block per action. Long values continue on the next terminal line;
    honeyjar never splits a path or ID itself."""
    for action in actions:
        console.print(Text.assemble(f"{action.id:>3}  ", (action.key, "bold")))
        fields: list[tuple[str, str | Text]] = [
            ("File", view.show(action.path)),
            ("Change", action.change),
            ("Why", action.reason),
            ("Reversible", _reversible(action)),
        ]
        if show_status:
            fields.append(("Status", _status(action, action.id in chosen)))
        for name, value in fields:
            console.print(Text.assemble(f"     {name:<11}", value), overflow="ignore", crop=False)
        console.print()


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
    vault = Vault(ctx.home, keychain.default_store(keychain.VAULT_SERVICE))
    outcome = apply_actions(chosen, ctx, backups, vault=vault)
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
    old = [r for r in runs if r.is_older_than(RETENTION_DAYS, datetime.now(UTC))
           and not (is_tripwire_run(r) and r.status != "undone")]  # fmt: skip
    if old:
        console.print(
            f"{len(old)} backup run(s) are older than {RETENTION_DAYS} days; "
            "review or delete them with `honeyjar undo --list`."
        )


def _find_run(runs: list[Run], ref: str | None) -> Run:
    if ref is None:
        active = [r for r in runs if r.status != "undone" and not is_tripwire_run(r)]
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
        kind = " (tripwire)" if is_tripwire_run(run) else ""
        table.add_row(run.id, f"{run.created_at:%Y-%m-%d %H:%M:%S}", str(len(run.entries)),
                      run.status + kind + age)  # fmt: skip
    console.print(table)
    # Planted decoys stay for months; their runs are kept until the decoys are removed.
    old = [r for r in runs if r.is_older_than(RETENTION_DAYS, now)
           and not (is_tripwire_run(r) and r.status != "undone")]  # fmt: skip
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
    if is_tripwire_run(run):
        console.print(
            f"[red]Error:[/red] run {run.id} planted tripwire decoys; remove them with "
            "`honeyjar tripwire remove` so the decoy registry stays in step."
        )
        return 2
    store = keychain.default_store()
    if run.needs_key and store is None:
        console.print(f"[red]Error:[/red] {NO_KEYCHAIN}")
        return 2
    backups = Backups(ctx.home, ctx.key or b"", store)
    vault = Vault(ctx.home, keychain.default_store(keychain.VAULT_SERVICE))
    outcome = undo_run(run, ctx.home, backups, force=force, vault=vault)
    for entry in outcome.restored:
        console.print(Text(f"  {undo_message(entry)}"))
    for entry, reason in outcome.refused:
        console.print(Text(f"  not restored ~/{entry.path}: {reason}", style="yellow"))
    if outcome.refused:
        console.print(f"Run {run.id} is partly undone.")
        return 1
    console.print(f"Run {run.id} undone.")
    return 0
