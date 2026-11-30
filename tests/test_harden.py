"""honeyjar harden and undo, end to end against the fake home."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar import harden as harden_mod
from honeyjar import keychain
from honeyjar.backup import Backups, Run, list_runs
from honeyjar.cli import app
from honeyjar.detectors.base import ScanContext
from honeyjar.files import atomic_write
from honeyjar.harden import Kind, apply_actions, build_plan, history_lines, select, undo_run
from honeyjar.harden_cli import confirm, table_width_needed
from honeyjar.keys import load_or_create_key
from honeyjar.models import PathView
from honeyjar.scanner import run_scan
from honeyjar.vault import Vault
from tests.conftest import PlantedIdentifier, PlantedSecret
from tests.helpers import column_cells, fake_tools

runner = CliRunner()
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


def _cli(*args: str, answers: str = "") -> Result:
    return runner.invoke(app, list(args), input=answers, env={"COLUMNS": "200"})


def _plain(result: Result) -> str:
    return Text.from_ansi(result.output).plain


def tree_state(home: Path, *, include_honeyjar: bool = True) -> dict[str, tuple[str, int]]:
    """Content hash and mode of every path under ``home``."""
    state: dict[str, tuple[str, int]] = {}
    for path in sorted(home.rglob("*")):
        rel = path.relative_to(home).as_posix()
        if not include_honeyjar and rel.split("/")[0] == ".honeyjar":
            continue
        mode = path.lstat().st_mode & 0o7777
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "dir"
        state[rel] = (digest, mode)
    return state


@pytest.fixture
def home(fake_home: Path) -> Path:
    """Fixture home with a few loose permissions to fix."""
    (fake_home / ".aws").chmod(0o755)
    (fake_home / ".netrc").chmod(0o644)
    (fake_home / "projects/webapp/.env").chmod(0o640)
    load_or_create_key(fake_home)  # the first scan creates it; dry-run tests start after
    return fake_home


def _ctx(home: Path) -> ScanContext:
    return ScanContext.create(home)


def _plan(home: Path):  # type: ignore[no-untyped-def]
    ctx = _ctx(home)
    backups = Backups(home, ctx.key or b"", keychain.MemoryStore())
    return ctx, backups, build_plan(run_scan(ctx), ctx, backups.hash)


# --- planning ----------------------------------------------------------------


def test_plan_from_fixture(home: Path) -> None:
    _, _, plan = _plan(home)
    summary = [(a.id, a.kind.value, a.path.relative_to(home).as_posix()) for a in plan.actions]
    assert summary == [
        (1, "permissions", ".aws"),
        (2, "permissions", ".netrc"),
        (3, "permissions", "projects/webapp/.env"),
        (4, "settings", ".npmrc"),
        (5, "settings", ".config/pnpm/config.yaml"),
        (6, "settings", ".yarnrc.yml"),
        (7, "settings", ".bunfig.toml"),
        (8, "settings", ".config/pip/pip.conf"),
        (9, "settings", ".config/uv/uv.toml"),
        (10, "history", ".bash_history"),
        (11, "history", ".zsh_history"),
        (12, "migrate", ".npmrc"),
        (13, "migrate", ".pypirc"),
        (14, "migrate", ".claude.json"),
        (15, "migrate", ".codex/auth.json"),
    ]
    actions = {a.id: a for a in plan.actions}
    assert actions[1].change == "chmod 700 (currently 755)"
    assert actions[3].reason == "credential file is readable or writable by its group"
    assert actions[4].change == "set ignore-scripts=true, min-release-age=7"
    assert actions[10].change == "remove 2 lines (2, 3)"
    assert all(a.needs_backup for a in plan.actions if a.kind is not Kind.PERMISSIONS)
    titles = [item.title for item in plan.advice]
    assert titles[:4] == [
        "git credentials", "GitHub CLI: keychain storage", "Docker: credential store",
        "Cloud CLIs: short-lived credentials",
    ]  # fmt: skip
    assert titles[4:8] == ["Shell history", "pip builds", "uv cooldown per project", "uv builds"]
    assert [a.id for a in plan.actions if a.opt_in_only] == [9, 14, 15]
    assert "github oauth token (1)" in titles


def test_plan_without_findings_or_configs(tmp_path: Path) -> None:
    _, _, plan = _plan(tmp_path)
    assert plan.actions == []
    assert plan.advice == []


def test_unconfigured_tools_are_skipped(home: Path) -> None:
    for rel in (".npmrc", ".yarnrc.yml", ".bunfig.toml", ".config/pnpm/config.yaml",
                ".config/pip/pip.conf", ".config/uv/uv.toml"):  # fmt: skip
        (home / rel).unlink()
    _, _, plan = _plan(home)
    assert not [a for a in plan.actions if a.kind is Kind.SETTINGS]


def test_symlinked_and_unparsable_configs_become_advice(home: Path) -> None:
    (home / "dotfiles").mkdir()
    target = home / "dotfiles" / "npmrc"
    target.write_text((home / ".npmrc").read_text())
    target.chmod(0o600)
    (home / ".npmrc").unlink()
    (home / ".npmrc").symlink_to(target)
    (home / ".bunfig.toml").write_text("[install\nbroken = ")
    _, _, plan = _plan(home)
    paths = {a.path.name for a in plan.actions}
    assert ".npmrc" not in paths
    assert ".bunfig.toml" not in paths
    advice = {item.title: item.text for item in plan.advice}
    assert "symlink" in advice["npm settings"]
    assert "could not be parsed" in advice["bun settings"]
    assert "Symlinked credential files" in advice


def test_findings_outside_home_are_advice(home: Path, tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env").write_text("API_KEY=FAKE-harden-outside-0001\n")
    (work / ".env").chmod(0o644)
    ctx = ScanContext.create(home, roots=[home, work])
    backups = Backups(home, ctx.key or b"", keychain.MemoryStore())
    plan = build_plan(run_scan(ctx), ctx, backups.hash)
    assert all(a.path.is_relative_to(home) for a in plan.actions)
    assert any(item.title == "Files outside the scanned home" for item in plan.advice)


@pytest.mark.parametrize(
    ("only", "ids"),
    [
        (None, [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13]),
        ("migrate:ai-config:~/.claude.json,12", [12, 14]),
        ("1,3", [1, 3]),
        ("2-4, 11", [2, 3, 4, 11]),
        ("npm-config, perm:~/.aws", [1, 4]),
        ("uv-config", [9]),
        ("1-11", [1, 2, 3, 4, 5, 6, 7, 8, 10, 11]),  # ranges never include opt-in actions
        ("history:~/.zsh_history,3", [3, 11]),
    ],
)
def test_select(home: Path, only: str | None, ids: list[int]) -> None:
    _, _, plan = _plan(home)
    assert [a.id for a in select(plan.actions, only)] == ids


@pytest.mark.parametrize(
    ("only", "message"),
    [
        ("0,99", "no such action: 0, 99"),
        ("x", "no such action: x"),
        ("9", "#9 is the opt-in action uv-config; select it by ID: --only uv-config"),
    ],
)
def test_select_errors(home: Path, only: str, message: str) -> None:
    _, _, plan = _plan(home)
    with pytest.raises(ValueError, match=message):
        select(plan.actions, only)


def test_history_lines_handles_entries(tmp_path: Path) -> None:
    ctx = ScanContext.create(tmp_path)
    zsh = (
        b": 1:0;ls\n"
        b": 2:0;curl -H 'Authorization: Bearer FAKE-hist-0001' \\\n"
        b"  https://example.com\n"
        b": 3:0;echo done\n"
    )
    assert history_lines(zsh, tmp_path / ".zsh_history", ctx) == [1, 2]
    fish = (
        b"- cmd: ls\n  when: 1\n"
        b"- cmd: export GITHUB_TOKEN=FAKE-hist-0002\n  when: 2\n  paths:\n    - x\n"
        b"- cmd: pwd\n  when: 3\n"
    )
    assert history_lines(fish, tmp_path / "fish_history", ctx) == [2, 3, 4, 5]
    assert history_lines(b"git status\n\n", tmp_path / ".bash_history", ctx) == []


# --- dry run -----------------------------------------------------------------


def test_dry_run_changes_nothing(home: Path) -> None:
    before = tree_state(home)
    result = _cli("harden", "--home", str(home))
    assert result.exit_code == 0, result.output
    assert tree_state(home) == before
    text = _plain(result)
    assert "Dry run: nothing was changed." in text
    assert "Advice (not automated)" in text
    assert "FAKE-" not in result.output


def test_settings_actions_explain_trade_offs_and_opt_ins(home: Path) -> None:
    _, _, plan = _plan(home)
    for action in plan.actions:
        if action.kind is Kind.MIGRATE:
            assert action.note is not None
            assert action.note.startswith("Trade-off: ")
            assert "honeyjar exec --secret" in action.note
        elif action.kind is Kind.SETTINGS:
            assert action.note is not None
            assert action.note.startswith("Trade-off: ")
            assert action.key == action.reason.split(":")[0] + "-config"
            assert "Opt back in: " in action.note
        else:
            assert action.note is None
    text = _plain(_cli("harden", "--home", str(home)))
    assert "Trade-offs and how to opt back in" in text
    notes = text.split("Trade-offs and how to opt back in", 1)[1].split("Advice (not automated)")[0]
    for action_id, tool, expected in [
        (4, "npm", "npm rebuild <pkg> --ignore-scripts=false"),
        (5, "pnpm", "pnpm approve-builds <pkg>"),
        (6, "yarn", "dependenciesMeta"),
        (7, "bun", "bun pm trust <pkg>"),
        (8, "pip", "--uploaded-prior-to <ISO date>"),
        (9, "uv", "--exclude-newer false"),
    ]:
        key = f"{tool}-config"
        line = next(ln for ln in notes.splitlines() if ln.strip().startswith(f"{key}: "))
        assert line.strip().startswith(f"{key}: Trade-off:")
        assert expected in notes.split(f"{key}: ", 1)[1]
        assert action_id


def test_dry_run_with_only_still_changes_nothing(home: Path) -> None:
    before = tree_state(home)
    assert _cli("harden", "--home", str(home), "--only", "1-3").exit_code == 0
    assert tree_state(home) == before


def test_bad_only_exits_2(home: Path) -> None:
    result = _cli("harden", "--home", str(home), "--only", "42")
    assert result.exit_code == 2
    assert "no such action: 42" in result.output


# --- apply and undo ----------------------------------------------------------


def test_apply_all_then_undo_restores_everything(home: Path) -> None:
    original = tree_state(home, include_honeyjar=False)
    result = _cli("harden", "--home", str(home), "--apply", answers="a\n")
    assert result.exit_code == 0, result.output
    text = _plain(result)
    assert "Applied 12 of 12 actions in run" in text
    assert "exclude-newer" not in (home / ".config/uv/uv.toml").read_text()
    assert re.search(
        r"Score 12 → \d+ \(\+\d+\)\. Snapshots \S+ \(before\) and \S+ \(after\)\.", text
    )

    assert (home / ".aws").stat().st_mode & 0o777 == 0o700
    assert (home / ".netrc").stat().st_mode & 0o777 == 0o600
    npmrc = (home / ".npmrc").read_text()
    assert npmrc.endswith("ignore-scripts=true\nmin-release-age=7\n")
    assert "_authToken=${NPM_TOKEN?}" in npmrc
    assert "FAKE-" not in npmrc
    assert "FAKE-history" not in (home / ".zsh_history").read_text()
    assert (home / ".zsh_history").read_text().count("\n") == 2
    assert (
        "# Lets every dependency run install scripts"
        in (home / ".config/pnpm/config.yaml").read_text()
    )
    for rel in (".npmrc", ".zsh_history", ".config/pip/pip.conf"):
        assert (home / rel).stat().st_mode & 0o777 == 0o600

    [run], _ = list_runs(home)
    assert run.status == "applied"
    assert all(e.state == "applied" for e in run.entries)

    undone = _cli("undo", "--home", str(home))
    assert undone.exit_code == 0, undone.output
    assert f"Run {run.id} undone." in _plain(undone)
    assert tree_state(home, include_honeyjar=False) == original
    assert list_runs(home)[0][0].status == "undone"
    assert Vault(home, keychain.default_store(keychain.VAULT_SERVICE)).items() == []
    assert "already undone" in _plain(_cli("undo", run.id, "--home", str(home)))


def test_apply_is_idempotent(home: Path) -> None:
    _cli("harden", "--home", str(home), "--apply", answers="a\n")
    after_first = tree_state(home, include_honeyjar=False)
    _, _, plan = _plan(home)
    # only the opt-in actions are left: uv-config and the two AI tool configs
    assert [a.id for a in plan.actions] == [1, 2, 3]
    assert all(a.opt_in_only for a in plan.actions)
    second = _cli("harden", "--home", str(home), "--apply")
    assert "Nothing to apply." in _plain(second)
    assert tree_state(home, include_honeyjar=False) == after_first
    assert len(list_runs(home)[0]) == 1


def test_backups_are_never_plaintext(
    home: Path,
    planted_secrets: list[PlantedSecret],
    planted_identifiers: list[PlantedIdentifier],
    memory_keychain: keychain.MemoryStore,
) -> None:
    _cli("harden", "--home", str(home), "--apply", answers="a\n")
    values = [s.value for s in planted_secrets] + [i.value for i in planted_identifiers]
    values += [base64.b64encode(f"fake-dev:{s.value}".encode()).decode()
               for s in planted_secrets if s.encoding]  # fmt: skip
    files = [p for p in (home / ".honeyjar").rglob("*") if p.is_file()]
    assert any(p.suffix == ".bin" for p in files)
    for path in files:
        content = path.read_bytes()
        assert b"FAKE" not in content, path
        for value in values:
            assert value.encode() not in content
        for data_key in memory_keychain.items.values():
            assert data_key not in content
            assert data_key.hex().encode() not in content
        assert path.stat().st_mode & 0o777 == 0o600


def test_answers_yes_no_quit(home: Path) -> None:
    result = _cli("harden", "--home", str(home), "--apply", answers="y\nmaybe\nn\ny\nq\n")
    assert result.exit_code == 0, result.output
    assert "Applied 2 of 2 actions" in _plain(result)
    assert (home / ".aws").stat().st_mode & 0o777 == 0o700
    assert (home / ".netrc").stat().st_mode & 0o777 == 0o644
    assert (home / "projects/webapp/.env").stat().st_mode & 0o777 == 0o600
    assert "ignore-scripts" not in (home / ".npmrc").read_text()


def test_only_and_end_of_input(home: Path) -> None:
    result = _cli("harden", "--home", str(home), "--apply", "--only", "4,10")
    assert "Nothing applied." in _plain(result)  # EOF at the first prompt means quit
    result = _cli("harden", "--home", str(home), "--apply", "--only", "4,10", answers="y\ny\n")
    assert "Applied 2 of 2 actions" in _plain(result)
    assert (home / ".aws").stat().st_mode & 0o777 == 0o755


def test_no_keychain_refuses_content_changes(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keychain, "default_store", lambda _service=keychain.SERVICE: None)
    npmrc = (home / ".npmrc").read_bytes()
    result = _cli("harden", "--home", str(home), "--apply", answers="a\n")
    assert "No OS keychain is available" in result.output
    assert (
        "Skipping npm-config, pnpm-config, yarn-config, bun-config, pip-config, "
        "history:~/.bash_history, history:~/.zsh_history, migrate:npm, migrate:pypi."
    ) in _plain(result)
    assert "Applied 3 of 3 actions" in _plain(result)
    assert (home / ".npmrc").read_bytes() == npmrc
    assert (home / ".netrc").stat().st_mode & 0o777 == 0o600
    assert not list((list_runs(home)[0][0].directory / "files").iterdir())


def test_file_changed_since_plan_is_skipped(home: Path) -> None:
    ctx, backups, plan = _plan(home)
    (home / ".npmrc").write_text("registry=https://example.com/\n")
    outcome = apply_actions([a for a in plan.actions if a.id == 4], ctx, backups)
    assert outcome.applied == []
    assert outcome.skipped[0][1].startswith("changed since the plan was made")
    assert outcome.run is None  # nothing recorded, run discarded


def test_already_done_actions_are_skipped(home: Path) -> None:
    ctx, backups, plan = _plan(home)
    (home / ".aws").chmod(0o700)
    outcome = apply_actions([plan.actions[0]], ctx, backups)
    assert outcome.skipped == [(plan.actions[0], "already done")]


def test_interrupted_apply_can_be_undone(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = tree_state(home, include_honeyjar=False)
    ctx, backups, plan = _plan(home)
    real_write = atomic_write
    calls = {"n": 0}

    def crash_on_second(path: Path, data: bytes, *, mode: int | None = None) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("power cut")
        real_write(path, data, mode=mode)

    monkeypatch.setattr(harden_mod, "atomic_write", crash_on_second)
    vault = Vault(home, keychain.MemoryStore())
    outcome = apply_actions(plan.actions, ctx, backups, vault=vault)
    assert [a.id for a, _ in outcome.skipped] == [5]
    assert outcome.run is not None
    run = Run.load(outcome.run.directory)
    pending = [e for e in run.entries if e.state == "pending"]
    assert [e.path for e in pending] == [".config/pnpm/config.yaml"]
    monkeypatch.setattr(harden_mod, "atomic_write", real_write)
    result = undo_run(run, home, backups, vault=vault)
    assert result.refused == []
    assert tree_state(home, include_honeyjar=False) == original
    assert vault.items() == []


def test_undo_refuses_changed_files_unless_forced(home: Path) -> None:
    original_npmrc = (home / ".npmrc").read_bytes()
    _cli("harden", "--home", str(home), "--apply", "--only", "2,4", answers="a\n")
    (home / ".npmrc").write_text("edited by hand\n")
    (home / ".netrc").chmod(0o640)
    result = _cli("undo", "--home", str(home))
    assert result.exit_code == 1
    text = _plain(result)
    assert "not restored ~/.npmrc: changed since honeyjar harden; use --force" in text
    assert "not restored ~/.netrc: permissions changed since (now 640); use --force" in text
    assert (home / ".npmrc").read_text() == "edited by hand\n"
    forced = _cli("undo", "--home", str(home), "--force")
    assert forced.exit_code == 0, forced.output
    assert (home / ".npmrc").read_bytes() == original_npmrc
    assert (home / ".netrc").stat().st_mode & 0o777 == 0o644


def test_undo_missing_file(home: Path) -> None:
    original = (home / ".npmrc").read_bytes()
    _cli("harden", "--home", str(home), "--apply", "--only", "4", answers="y\n")
    (home / ".npmrc").unlink()
    assert "no longer exists" in _plain(_cli("undo", "--home", str(home)))
    assert _cli("undo", "--home", str(home), "--force").exit_code == 0
    assert (home / ".npmrc").read_bytes() == original
    assert (home / ".npmrc").stat().st_mode & 0o777 == 0o600


def test_undo_selection_errors(home: Path) -> None:
    assert "no run to undo" in _plain(_cli("undo", "--home", str(home)))
    _cli("harden", "--home", str(home), "--apply", "--only", "1", answers="y\n")
    assert _cli("undo", "nope", "--home", str(home)).exit_code == 2


def test_undo_without_keychain(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli("harden", "--home", str(home), "--apply", "--only", "4", answers="y\n")
    monkeypatch.setattr(keychain, "default_store", lambda _service=keychain.SERVICE: None)
    result = _cli("undo", "--home", str(home))
    assert result.exit_code == 2
    assert "No OS keychain" in result.output


def test_undo_list_and_prune(home: Path, memory_keychain: keychain.MemoryStore) -> None:
    _cli("harden", "--home", str(home), "--apply", "--only", "4", answers="y\n")
    _cli("harden", "--home", str(home), "--apply", "--only", "1", answers="y\n")
    old, recent = list_runs(home)[0]
    manifest = json.loads(old.manifest_path.read_text())
    manifest["created_at"] = (datetime.now(UTC) - timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
    old.manifest_path.write_text(json.dumps(manifest))
    assert old.id in memory_keychain.items

    kept = _cli("undo", "--list", "--home", str(home), answers="n\n")
    text = _plain(kept)
    assert "older than 30 days" in text
    assert old.directory.exists()

    deleted = _cli("undo", "--list", "--home", str(home), answers="y\n")
    assert f"Deleted {old.id}." in _plain(deleted)
    assert not old.directory.exists()
    assert old.id not in memory_keychain.items
    assert [r.id for r in list_runs(home)[0]] == [recent.id]


def test_undo_list_empty(home: Path) -> None:
    assert "No hardening runs yet." in _plain(_cli("undo", "--list", "--home", str(home)))


# --- secrets and subprocesses ------------------------------------------------


class FakeSecurity:
    """Stands in for /usr/bin/security and records every call."""

    def __init__(self) -> None:
        self.items: dict[str, str] = {}
        self.calls: list[tuple[list[str], str | None]] = []
        self.outputs: list[str] = []

    def __call__(self, argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        self.calls.append((argv, stdin))
        out, code = "", 0
        if argv[1] == "-i":
            tokens = (stdin or "").split()
            self.items[tokens[tokens.index("-a") + 1]] = tokens[tokens.index("-w") + 1]
        elif argv[1] == "find-generic-password":
            account = argv[argv.index("-a") + 1]
            out, code = (self.items[account] + "\n", 0) if account in self.items else ("", 44)
        elif argv[1] == "delete-generic-password":
            self.items.pop(argv[argv.index("-a") + 1], None)
        self.outputs.append(out)
        return subprocess.CompletedProcess(argv, code, out, "")


def test_no_secret_in_subprocess_arguments_or_output(
    home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    planted_secrets: list[PlantedSecret],
) -> None:
    fake = FakeSecurity()
    stores = {
        service: keychain.MacKeychain(tmp_path / "test.keychain-db", service=service)
        for service in (keychain.SERVICE, keychain.VAULT_SERVICE)
    }
    monkeypatch.setattr(keychain, "_run", fake)
    monkeypatch.setattr(keychain, "default_store", lambda service=keychain.SERVICE: stores[service])
    applied = _cli("harden", "--home", str(home), "--apply", answers="a\n")
    assert {"npm", "pypi", "pypi-testpypi"} <= set(fake.items)  # migrated on stdin, hex-encoded
    undone = _cli("undo", "--home", str(home))
    assert applied.exit_code == 0, applied.output
    assert undone.exit_code == 0, undone.output
    [data_key] = fake.items.values()
    argv_text = " ".join(" ".join(argv) for argv, _ in fake.calls)
    assert data_key not in argv_text
    assert any(stdin and data_key in stdin for _, stdin in fake.calls)
    for secret in planted_secrets:
        assert secret.value not in argv_text
        for _, stdin in fake.calls:
            assert secret.value not in (stdin or "")
        for out in fake.outputs:
            assert secret.value not in out
    for output in (applied.output, undone.output):
        assert data_key not in output
        assert "FAKE-" not in output


def test_plan_never_truncates_paths(fake_home: Path) -> None:
    long_rel = ".config/github-copilot/hosts.json"
    (fake_home / ".config/github-copilot").mkdir(parents=True)
    (fake_home / long_rel).write_text('{"github.com": {"oauth_token": "FAKE-copilot-token-0001"}}')
    (fake_home / long_rel).chmod(0o644)
    for width in ("60", "80", "115", "250"):
        result = runner.invoke(app, ["harden", "--home", str(fake_home)], env={"COLUMNS": width})
        text = _plain(result)
        assert "…" not in text.split("Trade-offs")[0]
        assert any(
            line.split()[-1] == f"~/{long_rel}"
            if line.strip().startswith("File ")
            else f"~/{long_rel}" in line.split()
            for line in text.splitlines()
        ), width


def test_apply_and_undo_wording(home: Path) -> None:
    applied = _plain(_cli("harden", "--home", str(home), "--apply", answers="a\n"))
    for line in (
        "applied perm:~/.aws: chmod 700 (was 755)",
        "applied perm:~/.netrc: chmod 600 (was 644)",
        "applied perm:~/projects/webapp/.env: chmod 600 (was 640)",
        "applied npm-config (~/.npmrc): set ignore-scripts=true, min-release-age=7",
        "applied history:~/.zsh_history: removed 2 lines (2, 3)",
    ):
        assert line in applied, line
    assert "(now" not in applied
    undone = _plain(_cli("undo", "--home", str(home)))
    for line in (
        "restored ~/.aws to 755",
        "restored ~/.netrc to 644",
        "restored ~/projects/webapp/.env to 640",
        "restored ~/.npmrc from its backup",
        "restored ~/.zsh_history from its backup",
    ):
        assert line in undone, line
    assert "chmod" not in undone
    assert "(now" not in undone


def test_was_reports_the_mode_found_at_apply_time(home: Path) -> None:
    ctx, backups, plan = _plan(home)
    assert plan.actions[0].change == "chmod 700 (currently 755)"
    (home / ".aws").chmod(0o750)
    outcome = apply_actions([plan.actions[0]], ctx, backups)
    assert outcome.applied == [(plan.actions[0], "chmod 700 (was 750)")]


def test_only_marks_unselected_actions(home: Path) -> None:
    text = _plain(_cli("harden", "--home", str(home), "--only", "1,4"))
    statuses = column_cells(text, "Status", None, "#")
    assert statuses[0] == "selected"
    assert statuses[3] == "selected"
    assert statuses[1] == "skipped (not selected)"
    assert statuses[8] == "opt-in: add with --only uv-config"
    assert statuses.count("selected") == 2
    # the cell wraps; the ID itself stays whole
    assert statuses[13].startswith("opt-in: add with --only")
    assert statuses[13].endswith("migrate:ai-config:~/.claude.json")
    assert statuses.count("skipped (not selected)") == len(statuses) - 5


def test_no_status_column_when_everything_is_selected(home: Path) -> None:
    # opt-in actions are not selected by default
    for rel in (".config/uv/uv.toml", ".claude.json", ".codex/auth.json"):
        (home / rel).unlink()
    text = _plain(_cli("harden", "--home", str(home)))
    header = next(line for line in text.splitlines() if "Reversible" in line)
    assert "Status" not in header


def test_user_level_uv_cooldown_is_opt_in(home: Path) -> None:
    text = _plain(_cli("harden", "--home", str(home)))
    assert column_cells(text, "Status", None, "#")[8] == "opt-in: add with --only uv-config"
    notes = text.split("Trade-offs and how to opt back in", 1)[1]
    assert "applies to every uv project" in notes
    assert "Prefer a per-project cooldown" in notes
    assert 'Add `exclude-newer = "1 week"` under [tool.uv]' in text
    _cli("harden", "--home", str(home), "--apply", answers="a\n")
    assert "exclude-newer" not in (home / ".config/uv/uv.toml").read_text()
    by_number = _plain(_cli("harden", "--home", str(home), "--apply", "--only", "1"))
    assert "select it by ID: --only uv-config" in by_number
    assert "exclude-newer" not in (home / ".config/uv/uv.toml").read_text()
    applied = _plain(
        _cli("harden", "--home", str(home), "--apply", "--only", "uv-config", answers="y\n")
    )
    assert 'applied uv-config (~/.config/uv/uv.toml): set exclude-newer = "1 week"' in applied


def test_settings_only_changes_explain_the_unchanged_score(home: Path) -> None:
    text = _plain(_cli("harden", "--home", str(home), "--apply", "--only", "4", answers="y\n"))
    assert "Findings unchanged, so the score stays at 12" in text
    assert "Score 12 → 12" not in text
    assert re.search(r"Snapshots \S+ \(before\) and \S+ \(after\)\.", text)


def test_permission_fixes_show_the_score_change(home: Path) -> None:
    text = _plain(_cli("harden", "--home", str(home), "--apply", "--only", "2", answers="y\n"))
    # A finding's risk changed (.netrc is no longer world-readable), so the score line is
    # shown even though the rounded score may not move.
    assert re.search(r"Score 12 → \d+ \((\+\d+|±0)\)\.", text)
    assert "Findings unchanged" not in text


def test_actions_have_stable_ids(home: Path) -> None:
    _, _, plan = _plan(home)
    assert [a.key for a in plan.actions] == [
        "perm:~/.aws",
        "perm:~/.netrc",
        "perm:~/projects/webapp/.env",
        "npm-config",
        "pnpm-config",
        "yarn-config",
        "bun-config",
        "pip-config",
        "uv-config",
        "history:~/.bash_history",
        "history:~/.zsh_history",
        "migrate:npm",
        "migrate:pypi",
        "migrate:ai-config:~/.claude.json",
        "migrate:ai-config:~/.codex/auth.json",
    ]
    text = _plain(_cli("harden", "--home", str(home)))
    assert column_cells(text, "ID", "File", "#")[3] == "npm-config"


def test_prompts_name_each_action_by_id(home: Path) -> None:
    _, _, plan = _plan(home)
    view = PathView(home, None)
    prompts: list[str] = []

    def ask(question: str) -> str:
        prompts.append(question)
        return "n"

    confirm(plan.actions[:4], view, ask)
    assert prompts[0].startswith("Apply perm:~/.aws (#1): chmod 700 (currently 755)?")
    assert prompts[3].startswith("Apply npm-config (~/.npmrc) (#4): set ignore-scripts=true")


def test_ids_survive_renumbering(home: Path) -> None:
    """Fixing one permission shifts the numbers but not the IDs."""
    _cli("harden", "--home", str(home), "--apply", "--only", "perm:~/.aws", answers="y\n")
    _, _, plan = _plan(home)
    assert plan.actions[0].key == "perm:~/.netrc"
    applied = _plain(
        _cli("harden", "--home", str(home), "--apply", "--only", "npm-config", answers="y\n")
    )
    assert "applied npm-config (~/.npmrc)" in applied
    assert "exclude-newer" not in (home / ".config/uv/uv.toml").read_text()


# --- layouts --------------------------------------------------------------------


def _layout_text(home: Path, width: int) -> str:
    result = runner.invoke(app, ["harden", "--home", str(home)], env={"COLUMNS": str(width)})
    return _plain(result)


@pytest.mark.parametrize("width", [60, 80, 100, 115, 140, 180, 220])
def test_layout_follows_terminal_width(home: Path, width: int) -> None:
    _, _, plan = _plan(home)
    view = PathView(home, None)
    needed = table_width_needed(plan.actions, view, show_status=True)  # uv-config is opt-in
    text = _layout_text(home, width)
    plan_part = text.split("\nPlan\n", 1)[1].split("Trade-offs and how to opt back in")[0]
    paths = [view.show(a.path) for a in plan.actions]
    if width >= needed:
        header = next(line for line in plan_part.splitlines() if "Reversible" in line)
        assert header.split()[:3] == ["#", "ID", "File"]
        assert column_cells(plan_part, "ID", "File", "#")[3] == "npm-config"
        files = column_cells(plan_part, "File", "Change", "#")
        assert files == paths
        for line in plan_part.splitlines():
            assert len(line.rstrip()) <= width
    else:
        assert not any("Reversible" in line and "Why" in line for line in plan_part.splitlines())
        file_lines = [ln.split(None, 1)[1] for ln in plan_part.splitlines()
                      if ln.strip().startswith("File ")]  # fmt: skip
        assert file_lines == paths
        assert "     Change     chmod 700 (currently 755)" in plan_part
        assert "     Status     opt-in: add with --only uv-config" in plan_part
        assert "  9  uv-config" in plan_part


def test_user_reported_width_uses_blocks(home: Path) -> None:
    """At 115 columns the 7-column table would split ~/.config/uv/uv.toml."""
    text = _layout_text(home, 115)
    assert "     File       ~/.config/uv/uv.toml" in text
    assert "uv.t\n" not in text


def test_wide_terminal_keeps_the_table(home: Path) -> None:
    text = _layout_text(home, 220)
    header = next(line for line in text.splitlines() if "Reversible" in line)
    assert header.split() == ["#", "ID", "File", "Change", "Why", "Reversible", "Status"]


def test_already_in_place(home: Path) -> None:
    (home / ".npmrc").write_text((home / ".npmrc").read_text() + "ignore-scripts=true\n")
    (home / ".config/pip/pip.conf").write_text("[global]\nuploaded-prior-to = P14D\n")
    (home / ".yarnrc.yml").write_text('npmMinimalAgeGate: "3d"\n')
    _, _, plan = _plan(home)
    in_place = [(i.key, i.text) for i in plan.in_place]
    assert ("npm-config", "ignore-scripts already enabled in ~/.npmrc") in in_place
    assert ("pip-config", "uploaded-prior-to already set in ~/.config/pip/pip.conf") in in_place
    assert (
        "yarn-config",
        "enableScripts already off in ~/.yarnrc.yml",
    ) in in_place
    assert ("yarn-config", "npmMinimalAgeGate already set in ~/.yarnrc.yml") in in_place
    assert ("perm:~/.ssh", "already 700") in in_place
    assert any(k == "perm" and "credential files are already readable only by you" in t
               for k, t in in_place)  # fmt: skip
    npm = next(a for a in plan.actions if a.key == "npm-config")
    assert npm.change == "set min-release-age=7"
    assert not [a for a in plan.actions if a.key in {"pip-config", "yarn-config"}]
    text = _plain(_cli("harden", "--home", str(home)))
    section = text.split("Already in place", 1)[1].split("Advice (not automated)")[0]
    assert "npm-config: ignore-scripts already enabled in ~/.npmrc" in section


def test_everything_in_place_still_explains(home: Path) -> None:
    _cli("harden", "--home", str(home), "--apply", answers="a\n")
    text = _plain(_cli("harden", "--home", str(home), "--only", "uv-config"))
    assert "Already in place" in text
    for line in (
        "npm-config: ignore-scripts already enabled in ~/.npmrc",
        "npm-config: min-release-age already 7 days or more in ~/.npmrc",
        "pnpm-config: dangerouslyAllowAllBuilds already off in ~/.config/pnpm/config.yaml",
        "perm:~/.aws: already 700",
    ):
        assert line in text, line


def test_version_gated_settings_are_not_in_place(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(harden_mod, "find_tools", fake_tools(tmp_path / "bin", {"npm": "10.9.4"}))
    (home / ".npmrc").write_text("ignore-scripts=true\n")
    _, _, plan = _plan(home)
    texts = [i.text for i in plan.in_place if i.key == "npm-config"]
    assert texts == ["ignore-scripts already enabled in ~/.npmrc"]
