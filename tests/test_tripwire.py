"""honeyjar tripwire: planting, removing, detecting and alerting."""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar import keychain
from honeyjar.backup import Backups, list_runs
from honeyjar.cli import app
from honeyjar.detectors.base import ScanContext
from honeyjar.scanner import run_scan
from honeyjar.tripwire import alerts, core, sources, tokens
from honeyjar.tripwire.alerts import AccessEvent, AlertLog, ProcessInfo
from honeyjar.tripwire.decoys import (
    KINDS,
    plan_decoys,
    read_canary,
    strip_aws_profile,
    strip_npm_scope,
)
from honeyjar.tripwire.registry import REGISTRY, Registry
from honeyjar.tripwire.sources import FakeSource
from honeyjar.vault import Vault

runner = CliRunner()


KEY = b"k" * 32


CANARY_KEY_ID = "AKIAZZCANARY0000TEST"


CANARY_SECRET = "FAKEcanarySecret0000000000000000000000ab"  # 40 characters


def _cli(*args: str, answers: str = "") -> Result:
    return runner.invoke(app, list(args), input=answers, env={"COLUMNS": "200"})


def _plain(result: Result) -> str:
    return Text.from_ansi(result.output).plain


def _tree(home: Path) -> dict[str, tuple[str, int]]:
    state = {}
    for path in sorted(home.rglob("*")):
        rel = path.relative_to(home).as_posix()
        if rel.split("/")[0] == ".honeyjar":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "dir"
        state[rel] = (digest, path.lstat().st_mode & 0o7777)
    return state


def _backups(ctx: ScanContext) -> Backups:
    return Backups(ctx.home, ctx.key or b"", keychain.default_store())


def _plant(home: Path, *extra: str) -> None:
    """Plant decoys through the API; accepts --only and --canary-aws like the CLI will."""
    args = list(extra)
    kinds = args[args.index("--only") + 1].split(",") if "--only" in args else list(KINDS)
    canary = None
    if "--canary-aws" in args:
        canary = read_canary(Path(args[args.index("--canary-aws") + 1]).read_text())
    ctx = ScanContext.create(home)
    planted = {d.kind for d in Registry.load(home).active()}
    planned, _ = plan_decoys(home, ctx.key or b"", planted, kinds=kinds, canary=canary)
    backups = _backups(ctx)
    result = core.plant(ctx, planned, core.to_actions(planned, backups.hash), backups)
    assert not result.skipped, result.skipped


def _remove(home: Path, *ids: str, force: bool = False) -> dict[str, str | None]:
    ctx = ScanContext.create(home)
    decoys = [d for d in Registry.load(home).decoys
              if not ids or any(d.id.startswith(i) for i in ids)]  # fmt: skip
    return {d.id: problem for d, problem in core.remove(ctx, decoys, _backups(ctx), force=force)}


def _registry(home: Path) -> Registry:
    return Registry.load(home)


def _whole_files(home: Path) -> list[Path]:
    return [d.file(home) for d in _registry(home).active() if d.whole_file]


@pytest.fixture
def home(fake_home: Path) -> Path:
    return fake_home


# --- decoy values ---


SHAPES = {
    "github": (tokens.github_token, r"ghp_[A-Za-z0-9]{36}"),
    "npm": (tokens.npm_token, r"npm_[A-Za-z0-9]{36}"),
    "stripe": (tokens.stripe_key, r"sk_live_[A-Za-z0-9]{24}"),
    "password": (tokens.password, r"[A-Za-z0-9]{20}"),
}


@pytest.mark.parametrize("kind", SHAPES)
def test_decoy_values_look_real_but_carry_the_tag(kind: str) -> None:
    make, shape = SHAPES[kind]
    for _ in range(50):
        value = make(KEY)
        assert re.fullmatch(shape, value), value
        assert tokens.is_decoy_value(value, KEY)
        assert not tokens.is_decoy_value(value, b"another machine's key 0000000000")


def test_aws_decoys_have_aws_shapes() -> None:
    key_id, secret = tokens.aws_key_pair(KEY)
    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", key_id)
    assert re.fullmatch(r"[A-Za-z0-9/+]{40}", secret)
    assert tokens.is_decoy_value(key_id, KEY)
    assert tokens.is_decoy_value(secret, KEY)


@pytest.mark.parametrize("make", [tokens.github_token, tokens.npm_token])
def test_checksummed_decoys_fail_the_public_checksum(make: object) -> None:
    for _ in range(200):
        value = make(KEY)  # type: ignore[operator]
        assert not tokens.checksum_valid(value)


def test_checksum_check_accepts_a_correct_checksum() -> None:
    body = "ghp_" + "a" * 30
    for checksum in tokens.github_checksums(body):
        assert tokens.checksum_valid(body + checksum)


def test_real_looking_values_are_not_decoys() -> None:
    for value in ("FAKE-npm-token-honeyjar-0001", "ghp_" + "x" * 36, "AKIAIOSFODNN7EXAMPLE", ""):
        assert not tokens.is_decoy_value(value, KEY)


# --- planting and removing ---


def test_plan_lists_four_decoys_and_changes_nothing(home: Path) -> None:
    before = _tree(home)
    planned, notes = plan_decoys(home, KEY, set())
    assert [p.id for p in planned] == [
        "aws-profile:backup-admin", "npm-scope:@billing-internal",
        "token-file:~/.config/release-bot/token", "dotenv:~/projects/legacy-billing-api/.env",
    ]  # fmt: skip
    assert notes == []
    assert _tree(home) == before


def test_plant_and_remove_round_trip_is_byte_identical(home: Path) -> None:
    original = _tree(home)
    _plant(home)
    registry = _registry(home)
    assert sorted(d.kind for d in registry.decoys) == ["aws-profile", "dotenv", "npm-scope",
                                                       "token-file"]  # fmt: skip
    assert (home / REGISTRY).stat().st_mode & 0o777 == 0o600
    assert "[backup-admin]" in (home / ".aws/credentials").read_text()
    for path in _whole_files(home):
        assert path.stat().st_mode & 0o777 == 0o600
    honeyjar_files = b"".join(p.read_bytes() for p in (home / ".honeyjar").rglob("*")
                              if p.is_file())  # fmt: skip
    for path in _whole_files(home):
        for value in re.findall(rb"(?:AKIA|ghp_|sk_live_)[A-Za-z0-9]+", path.read_bytes()):
            assert value not in honeyjar_files
    assert set(_remove(home).values()) == {None}
    assert _tree(home) == original
    assert _registry(home).decoys == []
    [run], _ = list_runs(home)
    assert run.status == "undone"


def test_plan_skips_planted_kinds_and_taken_names(home: Path) -> None:
    _plant(home, "--only", "token-file")
    (home / ".aws/config").write_text("[profile backup-admin]\nregion = eu-west-1\n")
    (home / "projects/legacy-billing-api").mkdir()
    planned, notes = plan_decoys(home, KEY, {d.kind for d in _registry(home).active()})
    assert [p.id for p in planned] == ["aws-profile:prod-backup", "npm-scope:@billing-internal",
                                       "dotenv:~/projects/billing-api-old/.env"]  # fmt: skip
    assert notes == ["token-file: already planted"]
    with pytest.raises(ValueError, match="unknown decoy kind: ssh"):
        plan_decoys(home, KEY, set(), kinds=["ssh"])


def test_remove_cuts_decoys_out_of_files_changed_since(home: Path) -> None:
    before_npmrc = (home / ".npmrc").read_text()
    before_aws = (home / ".aws/credentials").read_text()
    _plant(home, "--only", "aws,npm")
    with (home / ".npmrc").open("a") as handle:
        handle.write("save-exact=true\n")
    with (home / ".aws/credentials").open("a") as handle:
        handle.write("\n[work]\naws_access_key_id = AKIAFAKEWORK00000001\n")
    assert set(_remove(home).values()) == {None}
    assert (home / ".npmrc").read_text() == before_npmrc + "save-exact=true\n"
    assert (home / ".aws/credentials").read_text() == (
        before_aws + "\n[work]\naws_access_key_id = AKIAFAKEWORK00000001\n"
    )


def test_changed_decoy_file_needs_force(home: Path) -> None:
    _plant(home, "--only", "token-file")
    [path] = _whole_files(home)
    path.write_text("edited\n")
    [problem] = _remove(home).values()
    assert problem is not None
    assert "use --force" in problem
    assert _registry(home).decoys[0].state == "active"
    assert set(_remove(home, force=True).values()) == {None}
    assert not path.exists()


def test_missing_files_are_created_and_removed(tmp_path: Path) -> None:
    home = tmp_path / "empty"
    home.mkdir()
    _plant(home)
    assert (home / ".aws/credentials").read_text().startswith("[backup-admin]\n")
    assert (home / "legacy-billing-api/.env").exists()
    _remove(home)
    assert sorted(p.name for p in home.iterdir()) == [".honeyjar"]


def test_plant_canary_api(home: Path, tmp_path: Path) -> None:
    original = _tree(home)
    _plant(home, "--canary-aws", str(_canary_file(tmp_path)))
    [decoy] = _registry(home).decoys
    assert decoy.kind == "canary-aws"
    assert CANARY_SECRET in (home / ".aws/credentials").read_text()
    _remove(home)
    assert _tree(home) == original


def test_strip_helpers_refuse_values_that_are_not_ours() -> None:
    text = "[default]\nx = 1\n\n[backup-admin]\naws_access_key_id = REAL\n"
    assert strip_aws_profile(text, "backup-admin", lambda _v: False) is None
    assert strip_aws_profile(text, "missing", lambda _v: True) is None
    assert strip_aws_profile(text, "backup-admin", lambda _v: True) == "[default]\nx = 1\n"
    npmrc = "a=b\n\n@s:registry=https://h/\n//h/:_authToken=T\n"
    assert strip_npm_scope(npmrc, "@s h", lambda _v: False) is None
    assert strip_npm_scope(npmrc, "@s h", lambda _v: True) == "a=b\n"


def test_honeyjar_undo_leaves_tripwire_runs_alone(home: Path) -> None:
    _plant(home, "--only", "token-file")
    [run], _ = list_runs(home)
    assert "no run to undo" in _plain(_cli("undo", "--home", str(home)))
    refused = _cli("undo", run.id, "--home", str(home))
    assert refused.exit_code == 2
    assert "honeyjar tripwire remove" in _plain(refused)
    assert "(tripwire)" in _plain(_cli("undo", "--list", "--home", str(home)))


# --- canarytokens.org keys ---


def _canary_file(tmp_path: Path) -> Path:
    path = tmp_path / "canary-credentials"
    path.write_text(f"[default]\naws_access_key_id = {CANARY_KEY_ID}\n"
                    f"aws_secret_access_key = {CANARY_SECRET}\nregion = us-east-2\n")  # fmt: skip
    return path


@pytest.mark.parametrize(
    ("text", "message"),
    [("not ini", "not an AWS credentials file"),
     ("[x]\nregion = a\n", "no aws_access_key_id"),
     ("[x]\naws_access_key_id = nope\naws_secret_access_key = short\n", "shape")],
)  # fmt: skip
def test_bad_canary_files(text: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        read_canary(text)


# --- honeyjar never trips its own wires ---


@pytest.fixture
def opened(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every path opened through open(), io.open() or os.open()."""
    seen: list[str] = []
    real_io_open, real_os_open = io.open, os.open

    def spy_open(file: object, *args: object, **kwargs: object) -> object:
        if isinstance(file, (str, bytes, os.PathLike)):
            seen.append(os.path.realpath(os.fsdecode(file)))
        return real_io_open(file, *args, **kwargs)  # type: ignore[call-overload]

    def spy_os_open(path: object, *args: object, **kwargs: object) -> int:
        seen.append(os.path.realpath(os.fsdecode(path)))  # type: ignore[arg-type]
        return real_os_open(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(io, "open", spy_open)
    monkeypatch.setattr(builtins, "open", spy_open)
    monkeypatch.setattr(os, "open", spy_os_open)
    return seen


def test_scan_harden_and_report_never_open_decoys(home: Path, opened: list[str]) -> None:
    _plant(home)
    decoys = {os.path.realpath(p) for p in _whole_files(home)}
    assert len(decoys) == 2
    opened.clear()
    for args in (["scan"], ["scan", "--json"], ["report"], ["harden"]):
        result = _cli(*args, "--home", str(home))
        assert result.exit_code in (0, 1), (args, result.output)
    applied = _cli("harden", "--home", str(home), "--apply", answers="a\n")
    assert applied.exit_code == 0, applied.output
    assert "Applied" in _plain(applied)
    assert decoys.isdisjoint(opened)
    assert opened  # the spy saw the real config files being read


def test_scan_does_not_report_decoys(home: Path) -> None:
    before = {(f.path, f.fingerprint) for f in run_scan(ScanContext.create(home)).findings}
    _plant(home)
    after = {(f.path, f.fingerprint) for f in run_scan(ScanContext.create(home)).findings}
    assert after == before


def test_migrate_npm_leaves_the_decoy_token(home: Path) -> None:
    _plant(home, "--only", "npm")
    decoy_line = next(line for line in (home / ".npmrc").read_text().splitlines()
                      if "npm.billing.internal/:_authToken=" in line)  # fmt: skip
    result = _cli("harden", "--home", str(home), "--apply", "--only", "migrate:npm",
                  answers="y\n")  # fmt: skip
    assert result.exit_code == 0, result.output
    npmrc = (home / ".npmrc").read_text()
    assert "//registry.npmjs.org/:_authToken=${NPM_TOKEN?}" in npmrc
    assert decoy_line in npmrc
    assert [i.name for i in Vault(home, keychain.default_store(keychain.VAULT_SERVICE)).items()] \
        == ["npm"]  # fmt: skip


def _atime_works(tmp_path: Path) -> bool:
    return sources.atime_works(tmp_path)


def test_scan_leaves_decoy_access_times_alone(home: Path, tmp_path: Path) -> None:
    if not _atime_works(tmp_path):
        pytest.skip("reads do not update access times on this file system")
    _plant(home)
    assert core.check(home, notifier=None) == []  # arms every decoy
    _cli("scan", "--home", str(home))
    _cli("harden", "--home", str(home))
    assert core.check(home, notifier=None) == []


# --- alerts ---


def _event(decoy_id: str, kind: str = "open", process: ProcessInfo | None = None) -> AccessEvent:
    return AccessEvent(decoy_id, kind, datetime(2026, 11, 30, 12, 0, tzinfo=UTC), "fake", process)


def _watch(home: Path, events: list[AccessEvent], **kwargs: object) -> list[str]:
    source = FakeSource(events)
    calls = iter([False, True])
    shown: list[str] = []
    core.watch(home, source, stop=lambda: next(calls), on_alert=lambda a: shown.append(a.decoy),
               **kwargs)  # type: ignore[arg-type]  # fmt: skip
    assert set(source.watched) == {d.id for d in _registry(home).active() if d.watched}
    return shown


def test_watch_alerts_and_logs(home: Path, notifications: list[list[str]]) -> None:
    _plant(home)
    token = "token-file:~/.config/release-bot/token"
    worm = ProcessInfo(4242, "node", "/usr/local/bin/node")
    assert _watch(home, [_event(token, process=worm), _event("unknown")]) == [token]
    [alert] = AlertLog(home).read()
    assert alert.process == {"name": "node", "pid": 4242, "exe": "/usr/local/bin/node"}
    assert not alert.test
    log = home / alerts.ALERT_LOG
    assert log.stat().st_mode & 0o777 == 0o600
    assert len(notifications) == 1
    assert "release-bot/token was read by node (pid 4242)" in " ".join(notifications[0])


def test_alert_log_is_append_only(home: Path) -> None:
    _plant(home, "--only", "token-file")
    token = _registry(home).decoys[0].id
    _watch(home, [_event(token)])
    first = (home / alerts.ALERT_LOG).read_bytes()
    _watch(home, [_event(token, "missing")])
    second = (home / alerts.ALERT_LOG).read_bytes()
    assert second.startswith(first)
    assert [json.loads(line)["event"] for line in second.splitlines()] == ["open", "missing"]


def test_benign_readers_are_logged_but_not_alerted(
    home: Path, notifications: list[list[str]]
) -> None:
    _plant(home, "--only", "token-file")
    token = _registry(home).decoys[0].id
    spotlight = ProcessInfo(99, "mdworker_shared")
    assert _watch(home, [_event(token, process=spotlight)]) == [token]
    [alert] = AlertLog(home).read()
    assert alert.ignored == "benign reader mdworker_shared"
    assert notifications == []
    _watch(home, [_event(token, process=spotlight)], include_benign=True)
    assert AlertLog(home).read()[-1].ignored is None


def test_decoys_being_removed_do_not_alert(home: Path) -> None:
    _plant(home, "--only", "token-file")
    registry = _registry(home)
    registry.decoys[0].state = "removing"
    registry.save()
    assert _watch(home, [_event(registry.decoys[0].id)]) == []
    assert AlertLog(home).read() == []


def test_notifications(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[list[str]] = []
    monkeypatch.setattr(alerts, "run_notifier", sent.append)
    alerts.notify("title", 'quote " and $(x)', platform="darwin")
    assert sent[0][0] == "/usr/bin/osascript"
    assert sent[0][-2:] == ["title", 'quote " and $(x)']  # arguments, not script text
    monkeypatch.setattr(
        "honeyjar.tripwire.alerts.shutil.which", lambda _name: "/usr/bin/notify-send"
    )
    alerts.notify("title", "message", platform="linux")
    assert sent[1] == ["/usr/bin/notify-send", "--urgency=critical", "--app-name=honeyjar",
                       "title", "message"]  # fmt: skip
    monkeypatch.setattr("honeyjar.tripwire.alerts.shutil.which", lambda _name: None)
    alerts.notify("title", "message", platform="linux")
    assert len(sent) == 2


# --- access-time checks ---


@pytest.fixture
def atime_home(home: Path, tmp_path: Path) -> Path:
    if not _atime_works(tmp_path):
        pytest.skip("reads do not update access times on this file system")
    _plant(home, "--only", "token-file,dotenv")
    return home


def test_check_reports_each_read_once_and_rearms(atime_home: Path) -> None:
    home = atime_home
    assert core.check(home, notifier=None) == []
    env = home / "projects/legacy-billing-api/.env"
    env.read_bytes()
    env.read_bytes()
    [alert] = core.check(home, notifier=None)
    assert (alert.decoy, alert.event) == ("dotenv:~/projects/legacy-billing-api/.env", "atime")
    assert core.check(home, notifier=None) == []  # re-armed


def test_check_reports_deleted_decoys(atime_home: Path) -> None:
    (atime_home / ".config/release-bot/token").unlink()
    [alert] = core.check(atime_home, notifier=None)
    assert (alert.decoy, alert.event) == ("token-file:~/.config/release-bot/token", "missing")


# --- inotify ---


def _raw(wd: int, mask: int) -> bytes:
    return struct.pack("iIII", wd, mask, 0, 0)


def test_inotify_events_are_one_per_open() -> None:
    source = sources.InotifySource.__new__(sources.InotifySource)
    source._ids, source._paths, source._open = {1: "d"}, {1: Path("/x")}, {1: 0}
    source.overflowed = False
    data = b"".join([
        _raw(1, sources.IN_OPEN), _raw(1, sources.IN_ACCESS), _raw(1, sources.IN_ACCESS),
        _raw(1, sources.IN_CLOSE_NOWRITE), _raw(1, sources.IN_ACCESS), _raw(7, sources.IN_OPEN),
        _raw(-1, sources.IN_Q_OVERFLOW), _raw(1, sources.IN_MOVE_SELF),
        _raw(1, sources.IN_DELETE_SELF), _raw(1, sources.IN_IGNORED),
    ])  # fmt: skip
    events = source._parse(data)
    assert [e.kind for e in events] == ["open", "read", "moved", "missing"]
    assert source.overflowed
    assert source._ids == {}


def test_find_openers_reads_proc(tmp_path: Path) -> None:
    target = tmp_path / "decoy"
    target.write_text("x")
    proc = tmp_path / "proc"
    (proc / "4242/fd").mkdir(parents=True)
    (proc / "4242/fd/3").symlink_to(target)
    (proc / "4242/comm").write_text("node\n")
    (proc / "4242/exe").symlink_to("/usr/local/bin/node")
    (proc / "77/fd").mkdir(parents=True)
    (proc / "77/fd/1").symlink_to(tmp_path)
    (proc / "self").mkdir()
    assert sources.find_openers(target, proc) == [ProcessInfo(4242, "node", "/usr/local/bin/node")]
    assert sources.find_openers(target, tmp_path / "nothing") == []


linux_only = pytest.mark.skipif(sys.platform != "linux", reason="inotify is Linux-only")


@pytest.fixture
def inotify() -> Iterator[sources.InotifySource]:
    source = sources.InotifySource()
    yield source
    source.close()


def _drain(source: sources.InotifySource, wait: float = 3.0) -> list[AccessEvent]:
    """Events until a quiet spell after the first one, or until ``wait`` runs out."""
    events: list[AccessEvent] = []
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        batch = source.read(timeout=0.3)
        if batch:
            events += batch
        elif events:
            break
    return events


@linux_only
def test_inotify_sees_a_read_and_not_honeyjar(home: Path, inotify: sources.InotifySource) -> None:
    _plant(home)
    paths = core.watched_paths(_registry(home), home)
    assert inotify.watch(paths) == []
    for args in (["scan"], ["harden"], ["report"]):
        _cli(*args, "--home", str(home))
    core.check(home, notifier=None)
    assert _drain(inotify, wait=1.0) == []
    token = home / ".config/release-bot/token"
    # A separate reader that keeps the file open briefly, so it can be attributed.
    reader = subprocess.Popen(  # noqa: S603 - our interpreter, fixed script
        [sys.executable, "-c", "import sys, time; f = open(sys.argv[1], 'rb'); f.read(1); "
         "f.read(); time.sleep(1.5)", str(token)],
    )  # fmt: skip
    try:
        events = _drain(inotify)
    finally:
        reader.wait()
    [event] = events
    assert (event.decoy_id, event.kind) == ("token-file:~/.config/release-bot/token", "open")
    assert event.process is not None
    assert event.process.pid == reader.pid
    assert event.process.exe is not None


@linux_only
def test_inotify_watch_loop_end_to_end(
    home: Path, inotify: sources.InotifySource, notifications: list[list[str]]
) -> None:
    _plant(home, "--only", "dotenv")
    env = home / "projects/legacy-billing-api/.env"
    reads = iter([True, False])

    def stop() -> bool:
        if next(reads, False):
            env.read_bytes()
        return len(AlertLog(home).read()) >= 1

    core.watch(home, inotify, stop=stop)
    [alert] = AlertLog(home).read()
    assert alert.backend == "inotify"
    assert len(notifications) == 1
