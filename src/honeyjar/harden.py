"""Plan, apply and undo hardening actions.

The plan is derived from a scan and lists every change with its file, what
changes, why, and whether it can be undone. Nothing changes until
:func:`apply_actions` runs. Content edits are backed up (encrypted) first,
recorded as pending, written atomically and then marked applied, so
:func:`undo_run` can restore even an interrupted run.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from honeyjar.advice import advice_for
from honeyjar.backup import BackupError, Backups, Entry, Run
from honeyjar.detectors.base import ScanContext, SourceFile
from honeyjar.detectors.history import HistoryDetector
from honeyjar.detectors.shellrc import STARTUP_FILES
from honeyjar.files import UnsafePathError, atomic_create, atomic_write, write_private
from honeyjar.migrations import (
    MigrationSkipped,
    Transform,
    erase_git_credentials,
    find_helper,
    helper_name,
    import_git_credentials,
    migrate_json,
    migrate_npmrc,
    migrate_pypirc,
    migrate_shellrc,
    parse_git_credentials,
    store_moves,
    use_helper_in_gitconfig,
)
from honeyjar.models import PathView, ScanResult
from honeyjar.settings import CREATED_HEADER, TOOLS, Edit, ToolSettings
from honeyjar.vault import Vault, VaultError
from honeyjar.versions import Version, find_executables, show, tool_version

#: Folders that hold credentials and should be private to their owner.
CREDENTIAL_DIRS = (
    ".ssh", ".aws", ".docker", ".kube", ".honeyjar", ".gnupg", ".azure",
    ".config/gh", ".config/gcloud",
)  # fmt: skip
DIR_MODE = 0o700
FILE_MODE = 0o600

ContentEdit = Callable[[bytes], bytes]


def find_tools(*commands: str) -> list[str]:
    """Every install of ``commands`` on PATH and in the usual folders. Tests replace this."""
    return find_executables(commands)


class Kind(StrEnum):
    PERMISSIONS = "permissions"
    SETTINGS = "settings"
    HISTORY = "history"
    MIGRATE = "migrate"
    TRIPWIRE = "tripwire"


@dataclass(frozen=True, slots=True)
class FileMigration:
    """Move secrets out of one file into the vault."""

    transform: Transform


@dataclass(frozen=True, slots=True)
class GitMigration:
    """Import ~/.git-credentials into a keychain helper and delete the file."""

    helper: str
    helper_label: str
    gitconfig: Path


@dataclass(frozen=True, slots=True)
class Action:
    id: int
    kind: Kind
    path: Path
    change: str
    reason: str
    target_mode: int | None = None
    edit: ContentEdit | None = None
    #: Keyed hash of the content the plan was made from (content edits only).
    planned_hash: str | None = None
    #: Trade-offs and how to opt back in, shown with the action.
    note: str | None = None
    #: How the change reads once done ("removed 2 lines"), if it differs from ``change``.
    done: str | None = None
    #: The action creates a new file (undo deletes it) instead of editing one.
    creates: bool = False
    #: Left out unless chosen explicitly with --only (its side effects reach further).
    opt_in_only: bool = False
    #: Stable, human-readable ID such as ``npm-config`` or ``perm:~/.ssh``.
    key: str = ""
    #: How to move this file's secrets into the vault (migration actions only).
    migration: FileMigration | GitMigration | None = None

    @property
    def needs_backup(self) -> bool:
        return self.migration is not None or (self.edit is not None and not self.creates)

    @property
    def undo(self) -> str:
        return "honeyjar undo (encrypted backup)" if self.needs_backup else "honeyjar undo"


@dataclass(frozen=True, slots=True)
class AdviceItem:
    title: str
    text: str


@dataclass
class Plan:
    actions: list[Action]
    advice: list[AdviceItem]
    result: ScanResult
    #: Settings and permissions that already meet honeyjar's targets.
    in_place: list[InPlace] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class InPlace:
    key: str
    text: str


# --- planning ----------------------------------------------------------------


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _exposure(mode: int) -> str:
    if mode & 0o007:
        return "readable or writable by other users"
    return "readable or writable by its group"


def _inside(path: Path, home: Path) -> bool:
    return path.is_relative_to(home) and not path.is_symlink()


def history_lines(data: bytes, path: Path, ctx: ScanContext) -> list[int]:
    """0-based indexes of history lines to remove: lines with secrets plus their entry.

    A multi-line zsh/bash entry (trailing backslash) and a fish entry with its
    indented metadata are removed whole.
    """
    lines = data.split(b"\n")
    detector = HistoryDetector()
    fish = path.name == "fish_history"
    remove: set[int] = set()
    for index, raw in enumerate(lines):
        if not raw.strip():
            continue
        text = raw.decode("utf-8", errors="replace")
        src = SourceFile("history", path, text, key=ctx.key, skip=ctx.decoys.fingerprints)
        detector.parse(src, ctx)
        if not src.findings:
            continue
        first = last = index
        if fish:
            while first > 0 and lines[first].startswith(b"  "):
                first -= 1
            while last + 1 < len(lines) and lines[last + 1].startswith(b"  "):
                last += 1
        else:
            while first > 0 and lines[first - 1].endswith(b"\\"):
                first -= 1
            while last + 1 < len(lines) and lines[last].endswith(b"\\"):
                last += 1
        remove.update(range(first, last + 1))
    return sorted(remove)


def _history_edit(path: Path, ctx: ScanContext) -> ContentEdit:
    def edit(data: bytes) -> bytes:
        drop = set(history_lines(data, path, ctx))
        return b"\n".join(line for i, line in enumerate(data.split(b"\n")) if i not in drop)

    return edit


def _settings_edit(tool_edit: Edit, skip: frozenset[str]) -> ContentEdit:
    def edit(data: bytes) -> bytes:
        return tool_edit(data.decode("utf-8"), skip)[0].encode("utf-8")

    return edit


def _line_list(indexes: list[int]) -> str:
    shown = ", ".join(str(i + 1) for i in indexes[:6])
    return shown + (", …" if len(indexes) > 6 else "")


_PREFIX = {
    Kind.PERMISSIONS: "perm",
    Kind.HISTORY: "history",
    Kind.SETTINGS: "settings",
    Kind.MIGRATE: "migrate",
    Kind.TRIPWIRE: "tripwire",
}

#: In a skip set: leave the whole tool alone.
SKIP_TOOL = "*"


def _version_gate(
    tool: ToolSettings, view: PathView
) -> tuple[bool, frozenset[str], list[AdviceItem]]:
    """Whether the tool is installed, settings its versions cannot use, and advice about it.

    Every install found is checked and settings follow the oldest, since all
    of them read the same user config. Yarn is never run (``check_version``
    is False): a Corepack shim may download it.
    """
    executables = find_tools(*tool.commands)
    if not executables:
        return False, frozenset(), []
    if not tool.check_version or not (tool.minimums or tool.tool_minimum):
        return True, frozenset(), []
    found = [(exe, tool_version(exe)) for exe in executables]
    notes: list[AdviceItem] = []
    if len(found) > 1:
        listed = "; ".join(
            f"{view.show(Path(exe))} {show(v) if v else '(version unknown)'}" for exe, v in found
        )
        notes.append(AdviceItem(
            f"{tool.tool} installs found",
            f"{listed}. They all read the same user config, so honeyjar applies only the "
            "settings the oldest one supports.",
        ))  # fmt: skip
    unknown = [exe for exe, version in found if version is None]
    if unknown:
        gated = {SKIP_TOOL} if tool.tool_minimum else set(tool.minimums)
        names = ", ".join(f"`{view.show(Path(exe))} --version`" for exe in unknown)
        notes.append(AdviceItem(
            f"{tool.tool} version unknown",
            f"{names} did not report a version, so honeyjar skipped the {tool.tool} settings "
            "that need a minimum version. Check the version yourself.",
        ))  # fmt: skip
        return True, frozenset(gated), notes
    known = [(exe, version) for exe, version in found if version is not None]
    oldest_exe, version = min(known, key=lambda item: item[1])
    who = f"{tool.tool} {show(version)}"
    if len(known) > 1:
        who += f" ({view.show(Path(oldest_exe))}, the oldest install)"
    return True, *_gate_on(tool, version, who, notes)


def _gate_on(
    tool: ToolSettings, version: Version, who: str, notes: list[AdviceItem]
) -> tuple[frozenset[str], list[AdviceItem]]:
    if tool.tool_minimum and version < tool.tool_minimum:
        notes.append(AdviceItem(
            f"Upgrade {tool.tool} to {show(tool.tool_minimum)} to enable its settings",
            f"{who} is installed. honeyjar writes the global config file that {tool.tool} "
            f"{show(tool.tool_minimum)} and later read. With your version, "
            "`pnpm config set minimumReleaseAge 10080 --location=user` lets pnpm write the "
            "setting where it reads it, if your version supports it.",
        ))  # fmt: skip
        return frozenset({SKIP_TOOL}), notes
    skip: set[str] = set()
    for key, minimum in tool.minimums.items():
        if version < minimum:
            skip.add(key)
            notes.append(AdviceItem(
                f"Upgrade {tool.tool} to {show(minimum)} to enable {key}",
                f"{who} is installed; {key} needs {show(minimum)} or later, so honeyjar left "
                "it out. The other settings still apply.",
            ))  # fmt: skip
    return frozenset(skip), notes


def _constant(data: bytes) -> ContentEdit:
    def edit(_old: bytes) -> bytes:
        return data

    return edit


def build_plan(
    result: ScanResult,
    ctx: ScanContext,
    hasher: Callable[[bytes], str],
    *,
    platform: str | None = None,
) -> Plan:
    platform = platform or sys.platform
    home = ctx.home
    view = PathView(home, ctx.real_home)
    actions: list[Action] = []
    advice: list[AdviceItem] = []

    def add(kind: Kind, path: Path, change: str, reason: str, **extra: object) -> None:
        extra.setdefault("key", f"{_PREFIX[kind]}:{view.show(path)}")
        actions.append(Action(len(actions) + 1, kind, path, change, reason, **extra))  # type: ignore[arg-type]

    in_place: list[InPlace] = []

    # Permissions: credential folders, then files with findings.
    for rel in CREDENTIAL_DIRS:
        folder = home / rel
        if not folder.is_dir() or folder.is_symlink():
            continue
        if (mode := _mode(folder)) & 0o077:
            add(Kind.PERMISSIONS, folder, f"chmod 700 (currently {mode:03o})",
                f"credential folder is {_exposure(mode)}", target_mode=DIR_MODE)  # fmt: skip
        else:
            shown = view.show(folder)
            in_place.append(InPlace(f"perm:{shown}", f"already {mode:03o}"))
    outside: set[str] = set()
    linked: set[str] = set()
    private_files = 0
    for path in sorted({f.path for f in result.findings}):
        if not path.is_relative_to(home):
            outside.add(view.show(path))
            continue
        if path.is_symlink():
            linked.add(view.show(path))
            continue
        if not path.is_file():
            continue
        if (mode := _mode(path)) & 0o077:
            add(Kind.PERMISSIONS, path, f"chmod 600 (currently {mode:03o})",
                f"credential file is {_exposure(mode)}", target_mode=FILE_MODE)  # fmt: skip
        else:
            private_files += 1
    if private_files:
        noun = "file is" if private_files == 1 else "files are"
        in_place.append(InPlace(
            "perm", f"{private_files} credential {noun} already readable only by you",
        ))  # fmt: skip
    if outside:
        advice.append(AdviceItem(
            "Files outside the scanned home",
            "honeyjar only changes files inside the home directory. Review these yourself: "
            + ", ".join(sorted(outside)),
        ))  # fmt: skip
    if linked:
        advice.append(AdviceItem(
            "Symlinked credential files",
            "honeyjar does not change files through symlinks. Check the permissions of the "
            "files these point to: " + ", ".join(sorted(linked)),
        ))  # fmt: skip

    # Package-manager settings: edit existing user configs; create one for tools
    # that are installed but have none. Tools that are not installed are skipped.
    for tool in TOOLS:
        installed, skip, notes = _version_gate(tool, view)
        advice += notes
        if SKIP_TOOL in skip:
            continue
        for rel in tool.paths:
            path = home / rel
            if not os.path.lexists(path):
                continue
            shown = view.show(path)
            if path.is_symlink() or not path.is_file():
                advice.append(AdviceItem(
                    f"{tool.tool} settings",
                    f"{shown} is a symlink or not a regular file, so honeyjar will not edit it. "
                    f"Make the change in the file it points to: {tool.reason}.",
                ))  # fmt: skip
                break
            data = path.read_bytes()
            try:
                text = data.decode("utf-8")
                _, changes = tool.edit(text, skip)
                in_place += _satisfied(tool, text, skip, view.show(path))
            except Exception as exc:  # parser errors vary; content is never shown
                advice.append(AdviceItem(
                    f"{tool.tool} settings",
                    f"{shown} could not be parsed ({type(exc).__name__}); edit it by hand.",
                ))  # fmt: skip
                break
            if changes:
                add(Kind.SETTINGS, path, "set " + ", ".join(changes),
                    f"{tool.tool}: {tool.reason}", edit=_settings_edit(tool.edit, skip),
                    planned_hash=hasher(data), note=tool.note,
                    opt_in_only=tool.opt_in_only, key=f"{tool.tool}-config")  # fmt: skip
            break
        else:
            if installed:
                path = home / tool.create_path(home, platform)
                content, changes = tool.edit(CREATED_HEADER, skip)
                if not changes:
                    continue
                listed = ", ".join(changes)
                add(Kind.SETTINGS, path, f"creates file with {listed}",
                    f"{tool.tool} is installed but has no user config: {tool.reason}",
                    edit=_constant(content.encode("utf-8")), creates=True, note=tool.note,
                    done=f"created with {listed}", opt_in_only=tool.opt_in_only,
                    key=f"{tool.tool}-config")  # fmt: skip

    # Shell history: lines that contain detected secrets.
    history_files = sorted({f.path for f in result.findings if f.source == "history"})
    for path in history_files:
        if not _inside(path, home) or not path.is_file():
            continue
        data = path.read_bytes()
        lines = history_lines(data, path, ctx)
        if lines:
            noun = "line" if len(lines) == 1 else "lines"
            shown_lines = f"{len(lines)} {noun} ({_line_list(lines)})"
            add(Kind.HISTORY, path, f"remove {shown_lines}",
                "shell history keeps secrets typed on the command line",
                edit=_history_edit(path, ctx), planned_hash=hasher(data),
                done=f"removed {shown_lines}")  # fmt: skip

    _plan_migrations(result, ctx, view, add, advice, platform)
    advice += _advice(result, ctx, bool(history_files))
    return Plan(actions, advice, result, in_place)


def _satisfied(tool: ToolSettings, text: str, skip: frozenset[str], shown: str) -> list[InPlace]:
    """Settings already in place in an existing config, one line each.

    Each setting is checked on its own: if editing only that setting changes
    nothing, it is already in place. Settings skipped for the installed
    version are not reported here; they appear as upgrade advice.
    """
    found = []
    for key, phrase in tool.satisfied.items():
        if key in skip:
            continue
        others = frozenset(tool.satisfied) - {key}
        if not tool.edit(text, others | skip)[1]:
            found.append(InPlace(f"{tool.tool}-config", f"{phrase} in {shown}"))
    return found


def _advice(result: ScanResult, ctx: ScanContext, has_history: bool) -> list[AdviceItem]:
    items: list[AdviceItem] = []
    if has_history:
        items.append(AdviceItem(
            "Shell history",
            "Keep secrets out of history: in zsh add `setopt HIST_IGNORE_SPACE` to ~/.zshrc, "
            "in bash add `HISTCONTROL=ignorespace` to ~/.bashrc, then start a command with a "
            "space to keep it out. Close other open shells after cleaning: a running shell can "
            "write its in-memory history back to the file.",
        ))  # fmt: skip
    if any(os.path.lexists(ctx.home / p) for p in TOOLS[4].paths):
        items.append(AdviceItem(
            "pip builds",
            "Building a source distribution runs its code. `only-binary = :all:` in pip.conf "
            "refuses source builds, but packages without wheels will then fail to install.",
        ))  # fmt: skip
    if os.path.lexists(ctx.home / TOOLS[5].paths[0]) or find_tools("uv"):
        items.append(AdviceItem(
            "uv cooldown per project",
            'Add `exclude-newer = "1 week"` under [tool.uv] in a project\'s pyproject.toml '
            "instead of a user-level setting. uv records the computed cutoff in that project's "
            "uv.lock and moves it only on `uv lock --upgrade` or `--refresh`, so other projects "
            "and existing lockfiles are unaffected.",
        ))  # fmt: skip
    if os.path.lexists(ctx.home / TOOLS[5].paths[0]):
        items.append(AdviceItem(
            "uv builds",
            "`no-build = true` in uv.toml refuses to build source distributions; packages "
            "without wheels will then fail to install.",
        ))  # fmt: skip
    counts = Counter(f.credential_type for f in result.findings)
    worst = {t: max(f.risk.rank for f in result.findings if f.credential_type == t) for t in counts}
    for kind in sorted(counts, key=lambda t: (-worst[t], -counts[t], t)):
        items.append(AdviceItem(f"{kind} ({counts[kind]})", advice_for(kind)))
    return items


_NUMBERS = re.compile(r"^(\d+)(?:-(\d+))?$")


def select(actions: Sequence[Action], only: str | None) -> list[Action]:
    """Actions chosen by ``--only``: IDs (``npm-config``), numbers or ranges (``1,3-5``).

    Without ``--only``, every action except opt-in ones. Opt-in actions are
    selected only by ID: a number naming one is an error, and ranges skip them.
    """
    if only is None:
        return [a for a in actions if not a.opt_in_only]
    by_number = {a.id: a for a in actions}
    by_key = {a.key: a for a in actions}
    wanted: set[int] = set()
    unknown: list[str] = []
    for part in (p.strip() for p in only.split(",")):
        if not part:
            continue
        numbers = _NUMBERS.match(part)
        if numbers is None:
            if part in by_key:
                wanted.add(by_key[part].id)
            else:
                unknown.append(part)
            continue
        start = int(numbers.group(1))
        end = int(numbers.group(2) or start)
        for number in range(start, end + 1):
            action = by_number.get(number)
            if action is None:
                unknown.append(str(number))
            elif not action.opt_in_only:
                wanted.add(number)
            elif start == end:
                raise ValueError(
                    f"#{number} is the opt-in action {action.key}; "
                    f"select it by ID: --only {action.key}"
                )
    if unknown:
        raise ValueError(f"no such action: {', '.join(unknown)}")
    return [a for a in actions if a.id in wanted]


# --- apply -------------------------------------------------------------------


@dataclass
class ApplyResult:
    run: Run | None
    #: Each applied action with what was done ("chmod 700 (was 755)").
    applied: list[tuple[Action, str]] = field(default_factory=list)
    skipped: list[tuple[Action, str]] = field(default_factory=list)


class _Skip(Exception):  # noqa: N818 - control flow, not an error
    """An action was not applied; the message says why."""


def _reason(exc: Exception) -> str:
    if isinstance(exc, BackupError | UnsafePathError):
        return str(exc)
    return type(exc).__name__


def apply_actions(
    actions: Sequence[Action],
    ctx: ScanContext,
    backups: Backups,
    *,
    vault: Vault | None = None,
    now: datetime | None = None,
) -> ApplyResult:
    outcome = ApplyResult(run=None)
    for action in actions:
        try:
            if outcome.run is None:
                outcome.run = backups.start_run(now)
            if action.migration is not None:
                result = _apply_migration(action, ctx, backups, outcome.run, vault)
            else:
                result = _apply_one(action, ctx, backups, outcome.run)
            outcome.applied.append((action, result))
        except _Skip as skip:
            outcome.skipped.append((action, str(skip)))
        except (OSError, BackupError) as exc:
            outcome.skipped.append((action, _reason(exc)))
    if outcome.run is not None and not outcome.run.entries:
        _discard(outcome.run)
        outcome.run = None
    return outcome


def _discard(run: Run) -> None:
    for path in sorted(run.directory.rglob("*"), reverse=True):
        path.rmdir() if path.is_dir() else path.unlink()
    run.directory.rmdir()


def _apply_one(action: Action, ctx: ScanContext, backups: Backups, run: Run) -> str:
    """Apply one action and return what was done. Raises _Skip if it was not applied."""
    path = action.path
    rel = path.relative_to(ctx.home).as_posix()
    if action.creates:
        return _create(action, ctx.home, rel, backups, run)
    if path.is_symlink():
        raise _Skip("is a symlink")
    current_mode = _mode(path)
    if action.kind is Kind.PERMISSIONS:
        assert action.target_mode is not None  # noqa: S101 - set for every permission action
        if current_mode == action.target_mode:
            raise _Skip("already done")
        entry = Entry(len(run.entries), rel, action.kind.value, action.change,
                      current_mode, action.target_mode)  # fmt: skip
        run.entries.append(entry)
        run.save()
        path.chmod(action.target_mode)
        result = f"chmod {action.target_mode:o} (was {current_mode:03o})"
    else:
        assert action.edit is not None  # noqa: S101 - set for every content action
        data = path.read_bytes()
        if backups.hash(data) != action.planned_hash:
            raise _Skip("changed since the plan was made; run honeyjar harden again")
        new = action.edit(data)
        if new == data:
            raise _Skip("already done")
        entry = Entry(len(run.entries), rel, action.kind.value, action.change, current_mode,
                      current_mode, backups.hash(data), backups.hash(new))  # fmt: skip
        backups.store_original(run, entry, data)
        run.entries.append(entry)
        run.save()
        atomic_write(path, new)
        result = action.done or action.change
    entry.state = "applied"
    run.save()
    return result


# --- undo --------------------------------------------------------------------


def _create(action: Action, home: Path, rel: str, backups: Backups, run: Run) -> str:
    path = action.path
    if os.path.lexists(path):
        raise _Skip("already exists now; run honeyjar harden again")
    missing: list[Path] = []
    for parent in Path(rel).parents:
        folder = home / parent
        if folder == home:
            break
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            raise _Skip(f"~/{parent.as_posix()} is a symlink or not a folder")
        if not folder.exists():
            missing.append(folder)
    missing.reverse()
    assert action.edit is not None  # noqa: S101 - set for every create action
    data = action.edit(b"")
    entry = Entry(len(run.entries), rel, action.kind.value, action.change, 0, 0o600,
                  applied_hash=backups.hash(data), created=True,
                  created_dirs=[m.relative_to(home).as_posix() for m in missing])  # fmt: skip
    run.entries.append(entry)
    run.save()
    for folder in missing:
        folder.mkdir(mode=0o700)
    atomic_create(path, data, mode=0o600)
    entry.state = "applied"
    run.save()
    return action.done or action.change


def undo_message(entry: Entry) -> str:
    """What undoing ``entry`` did, e.g. "restored ~/.docker to 755"."""
    shown = f"~/{entry.path}"
    extra = ""
    if entry.vault_items:
        extra = "; removed " + ", ".join(entry.vault_items) + " from the vault"
    elif entry.helper_erase:
        extra = f"; erased {len(entry.helper_erase)} credential(s) from the git helper"
    if entry.created:
        return f"deleted {shown}, which honeyjar created{extra}"
    if entry.backup is None:
        return f"restored {shown} to {entry.original_mode:03o}"
    if entry.deleted:
        return f"recreated {shown} from its backup"
    return f"restored {shown} from its backup{extra}"


@dataclass
class UndoResult:
    restored: list[Entry] = field(default_factory=list)
    refused: list[tuple[Entry, str]] = field(default_factory=list)


def undo_run(
    run: Run,
    home: Path,
    backups: Backups,
    *,
    force: bool = False,
    vault: Vault | None = None,
    now: datetime | None = None,
) -> UndoResult:
    """Restore a run's files in reverse order.

    Refuses files that changed since the run unless ``force``. Entries left
    pending by an interrupted run are restored only if they were changed.
    """
    outcome = UndoResult()
    for entry in reversed(run.entries):
        if entry.state == "restored":
            continue
        problem = undo_entry(run, entry, home, backups, force=force, vault=vault, now=now)
        if problem is None:
            outcome.restored.append(entry)
        else:
            outcome.refused.append((entry, problem))
    return outcome


def undo_entry(
    run: Run,
    entry: Entry,
    home: Path,
    backups: Backups,
    *,
    force: bool = False,
    vault: Vault | None = None,
    now: datetime | None = None,
) -> str | None:
    """Restore one entry of a run. Returns why it was refused, or None."""
    try:
        problem = _undo_one(entry, run, home, backups, force=force)
        if problem is None:
            problem = _undo_extras(entry, vault)
    except (OSError, BackupError) as exc:
        problem = _reason(exc)
    if problem is None:
        mark_restored(run, entry, now)
    return problem


def mark_restored(run: Run, entry: Entry, now: datetime | None = None) -> None:
    """Record ``entry`` as restored, and the run as undone once every entry is."""
    entry.state = "restored"
    if all(e.state == "restored" for e in run.entries):
        run.status = "undone"
        run.undone_at = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    run.save()


def is_tripwire_run(run: Run) -> bool:
    return bool(run.entries) and all(e.kind == Kind.TRIPWIRE.value for e in run.entries)


def _undo_one(entry: Entry, run: Run, home: Path, backups: Backups, *, force: bool) -> str | None:
    path = home / entry.path
    exists = os.path.lexists(path)
    if exists and path.is_symlink():
        return "is now a symlink"
    if entry.created:
        if exists:
            if backups.hash(path.read_bytes()) != entry.applied_hash and not force:
                return "changed since honeyjar created it; use --force to delete it anyway"
            path.unlink()
        for folder in reversed(entry.created_dirs):
            with contextlib.suppress(OSError):  # keep folders that are no longer empty
                (home / folder).rmdir()
        return None
    if entry.backup is None:
        if not exists:
            return "no longer exists"
        current = _mode(path)
        if current != entry.applied_mode:
            if entry.state == "pending" and current == entry.original_mode:
                return None  # interrupted before the change
            if not force:
                return f"permissions changed since (now {current:03o}); use --force"
        path.chmod(entry.original_mode)
        return None
    original = backups.read_original(run, entry)
    if not exists:
        if not force and not entry.deleted:
            return "no longer exists; use --force to recreate it"
        write_private(path, "", exclusive=True)
        atomic_write(path, original, mode=entry.original_mode)
        return None
    if entry.deleted and not force:
        return "was deleted by honeyjar but exists again; use --force to overwrite it"
    current_hash = backups.hash(path.read_bytes())
    if current_hash == entry.original_hash:
        path.chmod(entry.original_mode)
        return None  # never changed (interrupted) or already restored
    if current_hash != entry.applied_hash and not force:
        return "changed since honeyjar harden; use --force to overwrite"
    atomic_write(path, original, mode=entry.original_mode)
    return None


# --- migrations -----------------------------------------------------------------

_AI_JSON = (".claude.json", ".cursor/mcp.json", ".codeium/windsurf/mcp_config.json",
            ".codex/auth.json", ".gemini/settings.json", ".continue/config.json",
            ".claude/settings.json", ".claude/settings.local.json")  # fmt: skip
EXEC_NOTE = "Run the commands that need it with `honeyjar exec --secret {name}={env} -- <command>`."


def _readable(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _plan_migrations(
    result: ScanResult,
    ctx: ScanContext,
    view: PathView,
    add: Callable[..., None],
    advice: list[AdviceItem],
    platform: str,
) -> None:
    home = ctx.home
    with_findings = {f.path for f in result.findings}

    def plan_file(path: Path, key: str, transform: Transform, reason: str, note: str,
                  opt_in: bool = False) -> None:  # fmt: skip
        text = _readable(path) if path in with_findings else None
        if text is None:
            return
        try:
            _, moves = transform(text, leave=ctx.is_decoy_value)
        except ValueError:
            return
        if not moves:
            return
        names = ", ".join(m.name for m in moves)
        count = f"{len(moves)} secret{'s' if len(moves) > 1 else ''}"
        exec_hint = " ".join(EXEC_NOTE.format(name=m.name, env=m.env) for m in moves[:1])
        add(Kind.MIGRATE, path, f"move {count} to the vault ({names})", reason,
            key=key, migration=FileMigration(transform), opt_in_only=opt_in,
            note=f"{note} {exec_hint}", done=f"moved {names} to the vault")  # fmt: skip

    plan_file(home / ".npmrc", "migrate:npm", migrate_npmrc,
              "literal registry token in ~/.npmrc; it becomes a ${NPM_TOKEN?} reference",
              "Trade-off: npm sees the token only when run under honeyjar exec; installing "
              "public packages works without it. pnpm expands ${NAME} in ~/.npmrc, but its "
              "handling of the `?` form is not documented.")  # fmt: skip
    plan_file(home / ".pypirc", "migrate:pypi", migrate_pypirc,
              "literal upload token in ~/.pypirc; the password line is removed",
              "Trade-off: twine reads TWINE_PASSWORD (uv publish reads UV_PUBLISH_TOKEN), so "
              "uploads need honeyjar exec; the username stays in ~/.pypirc.")  # fmt: skip
    for rel in STARTUP_FILES:
        path = home / rel
        plan_file(path, f"migrate:ai-config:{view.show(path)}", migrate_shellrc,
                  "API key exported to every program started from your shell",
                  "Trade-off: the export line is replaced by a comment naming the vault item, so "
                  "programs started from your shell no longer get the key.")  # fmt: skip
    for rel in _AI_JSON:
        path = home / rel
        claude = rel == ".claude.json"
        plan_file(path, f"migrate:ai-config:{view.show(path)}", migrate_json(reference=claude),
                  "API key stored in an AI tool config (opt-in: tool behaviour not verified)",
                  "Trade-off: " + ("the value becomes ${NAME}; Claude Code documents this "
                  "expansion for .mcp.json MCP servers, and support in ~/.claude.json is "
                  "inferred, so start Claude under honeyjar exec." if claude else "the entry "
                  "is removed; whether the tool reads the variable from its environment is "
                  "not verified."), opt_in=True)  # fmt: skip
    _plan_git_migration(home, view, with_findings, add, advice, platform)
    advice += _keychain_advice(result)


def _plan_git_migration(
    home: Path,
    view: PathView,
    with_findings: set[Path],
    add: Callable[..., None],
    advice: list[AdviceItem],
    platform: str,
) -> None:
    creds = home / ".git-credentials"
    text = _readable(creds) if creds in with_findings else None
    entries = parse_git_credentials(text) if text else []
    if not entries:
        return
    helper = next(filter(None, (find_helper(git, platform) for git in find_tools("git"))), None)
    label = helper_name(platform)
    if helper is None:
        advice.append(AdviceItem(
            "git credentials",
            f"~/.git-credentials holds plaintext tokens, but git's {label} credential helper was "
            "not found, so honeyjar cannot move them. Install it, then run harden again.",
        ))  # fmt: skip
        return
    hosts = ", ".join(sorted({e.host for e in entries}))
    add(Kind.MIGRATE, creds,
        f"import {len(entries)} credential{'s' if len(entries) > 1 else ''} ({hosts}) "
        f"into git-credential-{label}, set "
        f"credential.helper = {label} in {view.show(home / '.gitconfig')}, delete this file",
        "plaintext git credentials", key="migrate:git-credentials",
        migration=GitMigration(helper, label, home / ".gitconfig"),
        note=f"Trade-off: git asks the {label} helper for these from now on. The helper is "
        "trusted to read what it stored, so a program running as you can still get them with "
        "`git credential fill`: they are off disk, not out of reach.",
        done=f"imported into git-credential-{label} and deleted")  # fmt: skip


def _keychain_advice(result: ScanResult) -> list[AdviceItem]:
    sources = {f.source for f in result.findings}
    items = []
    if "gh" in sources:
        items.append(AdviceItem(
            "GitHub CLI: keychain storage",
            "Run `gh auth logout`, then `gh auth login`. gh stores the token in the system "
            "credential store unless you pass --insecure-storage, which writes hosts.yml.",
        ))  # fmt: skip
    if "docker" in sources:
        items.append(AdviceItem(
            "Docker: credential store",
            "Run `docker logout <registry>`, set \"credsStore\" in ~/.docker/config.json "
            "(osxkeychain on macOS; secretservice or pass on Linux), then `docker login` again.",
        ))  # fmt: skip
    if sources & {"aws", "gcloud", "azure"}:
        items.append(AdviceItem(
            "Cloud CLIs: short-lived credentials",
            "Prefer logins that issue short-lived tokens: `aws configure sso` and "
            "`aws sso login`, `gcloud auth login` (and application-default credentials only "
            "when needed), and `az login` with short sessions.",
        ))  # fmt: skip
    return items


def _apply_migration(
    action: Action, ctx: ScanContext, backups: Backups, run: Run, vault: Vault | None
) -> str:
    if vault is None or vault.store is None:
        raise _Skip("no OS keychain for the vault")
    if action.path.is_symlink() or not action.path.is_file():
        raise _Skip("is missing, a symlink or not a regular file")
    try:
        if isinstance(action.migration, GitMigration):
            return _apply_git(action, action.migration, ctx, backups, run)
        assert isinstance(action.migration, FileMigration)  # noqa: S101 - set for migrations
        return _apply_file_migration(action, action.migration, ctx, backups, run, vault)
    except MigrationSkipped as exc:
        raise _Skip(str(exc)) from None


def _apply_file_migration(
    action: Action, spec: FileMigration, ctx: ScanContext, backups: Backups, run: Run, vault: Vault
) -> str:
    path = action.path
    data = path.read_bytes()
    try:
        new_text, moves = spec.transform(data.decode("utf-8"), leave=ctx.is_decoy_value)
    except (UnicodeDecodeError, ValueError):
        raise _Skip("could not be parsed") from None
    if not moves:
        raise _Skip("already done")
    created = store_moves(vault, moves)
    mode = _mode(path)
    new = new_text.encode("utf-8")
    entry = Entry(len(run.entries), path.relative_to(ctx.home).as_posix(), action.kind.value,
                  action.change, mode, mode, backups.hash(data), backups.hash(new),
                  vault_items=created)  # fmt: skip
    try:
        backups.store_original(run, entry, data)
    except BackupError:
        _remove_vault_items(vault, created)
        raise
    run.entries.append(entry)
    run.save()
    atomic_write(path, new)
    entry.state = "applied"
    run.save()
    return action.done or action.change


def _remove_vault_items(vault: Vault, names: list[str]) -> None:
    for name in names:
        with contextlib.suppress(VaultError):
            vault.remove(name)


def _apply_git(
    action: Action, spec: GitMigration, ctx: ScanContext, backups: Backups, run: Run
) -> str:
    creds = action.path
    data = creds.read_bytes()
    entries = parse_git_credentials(data.decode("utf-8", errors="replace"))
    if not entries:
        raise _Skip("already done")
    config = spec.gitconfig
    if config.is_symlink():
        raise _Skip(f"{config.name} is a symlink")
    import_git_credentials(spec.helper, entries)
    erase = [e.public() for e in entries]
    home = ctx.home
    try:
        old_config = config.read_bytes() if config.exists() else None
        new_config = use_helper_in_gitconfig(
            (old_config or b"").decode("utf-8"), spec.helper_label
        ).encode("utf-8")
        mode = _mode(config) if old_config is not None else 0o600
        config_entry = Entry(len(run.entries), config.relative_to(home).as_posix(),
                             action.kind.value, "credential.helper", mode, mode,
                             backups.hash(old_config) if old_config is not None else None,
                             backups.hash(new_config), created=old_config is None,
                             helper=spec.helper, helper_erase=erase)  # fmt: skip
        if old_config is not None:
            backups.store_original(run, config_entry, old_config)
        creds_mode = _mode(creds)
        creds_entry = Entry(len(run.entries) + 1, creds.relative_to(home).as_posix(),
                            action.kind.value, "deleted", creds_mode, creds_mode,
                            backups.hash(data), None, deleted=True)  # fmt: skip
        backups.store_original(run, creds_entry, data)
    except (BackupError, OSError):
        erase_git_credentials(spec.helper, erase)
        raise
    run.entries += [config_entry, creds_entry]
    run.save()
    if old_config is None:
        atomic_create(config, new_config, mode=0o600)
    else:
        atomic_write(config, new_config)
    config_entry.state = "applied"
    run.save()
    creds.unlink()
    creds_entry.state = "applied"
    run.save()
    return action.done or action.change


def _undo_extras(entry: Entry, vault: Vault | None) -> str | None:
    """Remove vault items and helper entries a migration created."""
    if entry.vault_items:
        if vault is None or vault.store is None:
            return "restored the file, but no OS keychain to remove vault items from"
        for name in entry.vault_items:
            try:
                vault.remove(name)
            except VaultError as exc:
                return f"restored the file, but could not remove {name}: {exc}"
    if entry.helper and entry.helper_erase:
        erase_git_credentials(entry.helper, entry.helper_erase)
    return None
