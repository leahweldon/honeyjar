"""macOS live monitoring: benign readers, the root filter, eslogger parsing and launchd files.

No real eslogger, sudo or launchd: eslogger output comes from fixtures.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import io
import json
import os
import plistlib
import re
import stat
import subprocess
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar import cli, versions
from honeyjar.cli import app
from honeyjar.tripwire import benign, core, esfilter, eslog, monitor
from honeyjar.tripwire.alerts import AccessEvent, Alert, AlertLog, ProcessInfo
from honeyjar.tripwire.registry import Registry
from honeyjar.tripwire.ui import alert_line
from tests.conftest import FIXTURES_DIR

ES = benign.ENDPOINT_SECURITY
MDWORKER = ProcessInfo(
    pid=812, name="mdworker_shared",
    exe="/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework"
        "/Versions/A/Support/mdworker_shared",
    ppid=1, signing_id="com.apple.mdworker_shared", team_id=None, platform_binary=True,
)  # fmt: skip


# --- benign readers ---


def test_apple_platform_reader_is_benign_by_signing_id() -> None:
    assert benign.benign_reason(MDWORKER, ES) == (
        "benign reader com.apple.mdworker_shared (Spotlight)"
    )


@pytest.mark.parametrize(
    "process",
    [
        # an ad-hoc signature can claim any signing ID
        replace(MDWORKER, exe="/Users/x/Downloads/mdworker_shared", platform_binary=False),
        replace(MDWORKER, exe="/System/../Users/x/mdworker_shared", platform_binary=False),
        # never by name
        replace(MDWORKER, signing_id="a.out-55554944", platform_binary=False),
        replace(MDWORKER, signing_id=""),
        # editors and command-line tools can be driven by malware
        ProcessInfo(
            9,
            "Code Helper (Plugin)",
            "/Applications/Visual Studio Code.app/x",
            signing_id="com.microsoft.VSCode.helper.plugin",
            team_id="UBF8T346G9",
            platform_binary=False,
        ),
        ProcessInfo(10, "less", "/usr/bin/less", signing_id="com.apple.less", platform_binary=True),
    ],
)
def test_other_readers_alert_on_macos(process: ProcessInfo) -> None:
    assert benign.benign_reason(process, ES) is None


def test_protected_folder_counts_when_not_a_platform_binary() -> None:
    xprotect = ProcessInfo(
        77, "XProtect", "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/"
        "XProtect", signing_id="com.apple.XProtectFramework.XProtect", platform_binary=False,
    )  # fmt: skip
    assert benign.benign_reason(xprotect, ES) == (
        "benign reader com.apple.XProtectFramework.XProtect (XProtect)"
    )


def test_linux_readers_match_by_name() -> None:
    assert benign.benign_reason(ProcessInfo(5, "restic"), "inotify") == "benign reader restic"
    assert benign.benign_reason(ProcessInfo(5, "mdworker_shared"), "inotify") is None
    assert benign.benign_reason(None, "inotify") is None
    assert benign.benign_reason(None, ES) is None


def test_signing_ids_are_apple_ids() -> None:
    assert all(s.startswith("com.apple.") for s in benign.APPLE_SIGNING_IDS)


# --- alert text ---


def _alert(event: str, process: ProcessInfo | None, backend: str = ES) -> Alert:
    return Alert(
        time="2026-12-08T10:00:00Z", decoy="dotenv:~/projects/x/.env", event=event,
        backend=backend, process=None if process is None else process.as_dict(),
    )  # fmt: skip


def test_alert_shows_signing_id_parent_and_unsigned() -> None:
    worm = ProcessInfo(4242, "node", "/opt/homebrew/bin/node", ppid=4100,
                       parent_exe="/bin/zsh", responsible_pid=300, signing_id="",
                       platform_binary=False)  # fmt: skip
    alert = _alert("open", worm)
    assert alert_line(alert) == (
        "2026-12-08 10:00:00 UTC  dotenv:~/projects/x/.env opened (Endpoint Security), node pid "
        "4242 (/opt/homebrew/bin/node), signing ID unsigned, parent pid 4100 (/bin/zsh), "
        "responsible pid 300"
    )
    assert alert.summary == "dotenv:~/projects/x/.env was read by node (pid 4242, unsigned)"
    signed = _alert("copied", replace(worm, signing_id="com.example.tool", team_id="ABCDE12345"))
    assert "copied (Endpoint Security)" in alert_line(signed)
    assert "signing ID com.example.tool, team ABCDE12345" in alert_line(signed)
    assert signed.summary.endswith("was copied by node (pid 4242, com.example.tool)")


def test_process_dict_keeps_only_reported_fields() -> None:
    assert ProcessInfo(1, "cat").as_dict() == {"pid": 1, "name": "cat", "exe": None}
    assert AccessEvent("x", "open", datetime(2026, 1, 1, tzinfo=UTC), ES).process is None


# --- root filter ---

ESLOGGER_FIXTURE = FIXTURES_DIR / "eslogger" / "events.jsonl"
TOKEN = ".config/release-bot/token"
DOTENV = "projects/legacy-billing-api/.env"


def _fixture_lines(home: Path) -> list[str]:
    """The fixture with @HOME@ replaced, spelled as each line spells paths."""
    lines = []
    for line in ESLOGGER_FIXTURE.read_text(encoding="utf-8").splitlines():
        shown = str(home).replace("/", "\\/") if "\\/" in line else str(home)
        lines.append(line.replace("@HOME@", shown))
    return lines


def _seq(line: str) -> int | None:
    found = re.search(r'"seq_num":(\d+)', line)
    return int(found.group(1)) if found else None


@pytest.fixture
def decoy_home(tmp_path: Path) -> Path:
    home = (tmp_path / "home").resolve()
    for rel in (TOKEN, DOTENV):
        (home / rel).parent.mkdir(parents=True, exist_ok=True)
        (home / rel).write_text("DECOY-CONTENT\n")
    return home


@pytest.fixture
def root_side(tmp_path: Path, decoy_home: Path) -> tuple[Path, Path]:
    """A path list and output folder laid out as the daemon sees them (owned by us here)."""
    folder = tmp_path / "root"
    out = folder / "events"
    out.mkdir(parents=True)
    out.chmod(0o755)
    paths = folder / "decoy-paths.json"
    paths.write_bytes(esfilter.dump_paths([str(decoy_home / TOKEN), str(decoy_home / DOTENV)]))
    paths.chmod(0o600)
    return paths, out


def _run_filter(paths: Path, out: Path, lines: list[str], **kwargs: int) -> esfilter.Filter:
    stream = paths.parent / "stream"
    stream.write_text("\n".join(lines) + "\n")
    output = esfilter.Output(str(out), os.getuid(), os.getgid(), os.getuid(), **kwargs)
    filt = esfilter.Filter(str(paths), output, os.getuid())
    fd = os.open(stream, os.O_RDONLY)
    try:
        filt.run(fd)
    finally:
        os.close(fd)
        output.close()
    return filt


@pytest.fixture
def touched(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every path opened (open, io.open, os.open) or examined (os.stat, os.lstat), as given."""
    seen: list[str] = []
    real: dict[str, Callable[..., Any]] = {
        "io_open": io.open, "os_open": os.open, "stat": os.stat, "lstat": os.lstat,
    }  # fmt: skip

    def note(path: object) -> None:  # abspath: realpath would call the lstat spy
        if isinstance(path, (str, bytes, os.PathLike)):
            seen.append(os.path.abspath(os.fsdecode(path)))  # noqa: PTH100 - resolve() would lstat

    def spy(name: str) -> Callable[..., Any]:
        def wrapped(path: Any, *args: Any, **kwargs: Any) -> Any:
            note(path)
            return real[name](path, *args, **kwargs)

        return wrapped

    monkeypatch.setattr(io, "open", spy("io_open"))
    monkeypatch.setattr(builtins, "open", spy("io_open"))
    monkeypatch.setattr(os, "open", spy("os_open"))
    monkeypatch.setattr(os, "stat", spy("stat"))
    monkeypatch.setattr(os, "lstat", spy("lstat"))
    return seen


def test_needles_cover_json_spellings() -> None:
    found = esfilter.needles(["/Users/a/b c", "/Users/é"])
    assert b"/Users/a/b c" in found
    assert b"\\/Users\\/a\\/b c" in found
    assert "/Users/é".encode() in found
    assert b"/Users/\\u00e9" in found


def test_filter_keeps_only_lines_naming_a_decoy(
    decoy_home: Path, root_side: tuple[Path, Path], touched: list[str]
) -> None:
    paths, out = root_side
    lines = _fixture_lines(decoy_home)
    touched.clear()
    filt = _run_filter(paths, out, lines)
    kept = (out / esfilter.EVENTS).read_text().splitlines()
    assert {_seq(line) for line in kept} == {1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}
    assert kept[0] == lines[0]  # copied byte for byte, never re-encoded
    assert filt.counts == {"lines": 15, "matched": 12, "dropped": 0}
    # The root side never opens or stats a decoy, only its own files.
    decoys = {str(decoy_home / TOKEN), str(decoy_home / DOTENV)}
    assert decoys.isdisjoint(touched)
    assert touched
    info = (out / esfilter.EVENTS).stat()
    assert (info.st_mode & 0o777, info.st_uid) == (0o600, os.getuid())


def test_filter_status_heartbeat(decoy_home: Path, root_side: tuple[Path, Path]) -> None:
    paths, out = root_side
    _run_filter(paths, out, _fixture_lines(decoy_home))
    status = json.loads((out / esfilter.STATUS).read_text())
    assert status["lines"] == 15
    assert status["matched"] == 12
    assert status["paths"] == 2
    assert status["paths_sha256"] == hashlib.sha256(paths.read_bytes()).hexdigest()
    assert status["problem"] is None
    assert (out / esfilter.STATUS).stat().st_mode & 0o777 == 0o600
    assert not (out / (esfilter.STATUS + ".tmp")).exists()


def test_filter_reports_a_match_soon(
    decoy_home: Path, root_side: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    paths, out = root_side
    filler = "x" * 1000
    match = _fixture_lines(decoy_home)[0]
    stream = paths.parent / "stream"  # three 64 KiB reads: no match, a match, no match
    stream.write_text("\n".join([filler] * 70 + [match] + [filler] * 70 + [filler] * 70) + "\n")
    output = esfilter.Output(str(out), os.getuid(), os.getgid(), os.getuid())
    filt = esfilter.Filter(str(paths), output, os.getuid())
    beats: list[int] = []
    real_heartbeat = filt.heartbeat

    def heartbeat() -> None:
        beats.append(filt.counts["matched"])
        real_heartbeat()

    monkeypatch.setattr(filt, "heartbeat", heartbeat)
    ticks = iter(range(0, 1000, 2))
    fd = os.open(stream, os.O_RDONLY)
    try:
        filt.run(fd, clock=lambda: float(next(ticks)))
    finally:
        os.close(fd)
        output.close()
    assert beats == [0, 1, 1]  # start, right after the match, end of stream
    assert filt.fresh is False


def test_filter_rotates_its_log(decoy_home: Path, root_side: tuple[Path, Path]) -> None:
    paths, out = root_side
    lines = _fixture_lines(decoy_home)
    _run_filter(paths, out, lines, rotate_bytes=6000)
    rotated = (out / (esfilter.EVENTS + ".1")).read_text().splitlines()
    current = (out / esfilter.EVENTS).read_text().splitlines()
    assert rotated
    assert current
    assert len(rotated[-1]) > 0
    assert {_seq(line) for line in rotated + current} <= {1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}


def test_filter_drops_overlong_lines(
    decoy_home: Path, root_side: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(esfilter, "MAX_LINE", 100)
    paths, out = root_side
    long = "x" * 70_000 + str(decoy_home / TOKEN)
    filt = _run_filter(paths, out, [long, _fixture_lines(decoy_home)[0][:90]])
    assert filt.counts["dropped"] == 1
    assert filt.counts["lines"] == 1  # the line after the long one still counts
    assert not (out / esfilter.EVENTS).exists()


def test_filter_reloads_a_changed_path_list(decoy_home: Path, root_side: tuple[Path, Path]) -> None:
    paths, out = root_side
    output = esfilter.Output(str(out), os.getuid(), os.getgid(), os.getuid())
    filt = esfilter.Filter(str(paths), output, os.getuid())
    assert filt.path_count == 2
    paths.write_bytes(esfilter.dump_paths([str(decoy_home / TOKEN)]))
    info = paths.stat()
    os.utime(paths, ns=(info.st_atime_ns, info.st_mtime_ns + 1_000_000))
    filt.reload()
    assert filt.path_count == 1
    paths.chmod(0o666)  # writable by others: refused, the last good list stays
    os.utime(paths, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000))
    filt.reload()
    assert filt.path_count == 1
    assert filt.problem is not None
    assert "not writable by others" in filt.problem


@pytest.mark.parametrize(
    "content", [b"[]", b'{"schema_version": 9, "paths": []}', b'{"schema_version": 1}', b"{"]
)
def test_filter_refuses_bad_path_lists(root_side: tuple[Path, Path], content: bytes) -> None:
    paths, out = root_side
    paths.write_bytes(content)
    output = esfilter.Output(str(out), os.getuid(), os.getgid(), os.getuid())
    filt = esfilter.Filter(str(paths), output, os.getuid())
    assert filt.needles == []
    assert filt.problem is not None


def test_filter_refuses_untrusted_places(tmp_path: Path, root_side: tuple[Path, Path]) -> None:
    paths, out = root_side
    out.chmod(0o777)
    with pytest.raises(esfilter.UntrustedError):
        esfilter.Output(str(out), os.getuid(), os.getgid(), os.getuid())
    out.chmod(0o755)
    with pytest.raises(esfilter.UntrustedError):
        esfilter.Output(str(out), os.getuid(), os.getgid(), owner=os.getuid() + 1)
    link = tmp_path / "link.json"
    link.symlink_to(paths)
    with pytest.raises(esfilter.UntrustedError, match="not a regular file"):
        esfilter.load_paths(str(link), os.getuid())


def test_ensure_fifo(tmp_path: Path) -> None:
    restarts: list[bool] = []
    fifo = tmp_path / "eslogger.fifo"
    esfilter.ensure_fifo(str(fifo), lambda: restarts.append(True))
    assert stat.S_ISFIFO(fifo.lstat().st_mode)
    assert fifo.lstat().st_mode & 0o777 == 0o600
    esfilter.ensure_fifo(str(fifo), lambda: restarts.append(True))
    assert restarts == []
    fifo.unlink()
    fifo.write_text("launchd created a regular file\n")
    esfilter.ensure_fifo(str(fifo), lambda: restarts.append(True))
    assert stat.S_ISFIFO(fifo.lstat().st_mode)
    assert restarts == [True]


def test_cap_log(tmp_path: Path) -> None:
    log = tmp_path / "eslogger.log"
    log.write_text("x" * 100)
    esfilter.cap_log(str(log), limit=200)
    assert log.stat().st_size == 100
    esfilter.cap_log(str(log), limit=50)
    assert log.stat().st_size == 0
    esfilter.cap_log(str(tmp_path / "missing.log"))


def test_filter_main_needs_root(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    args = ["--paths", "p", "--fifo", "f", "--out", "o", "--uid", "501", "--gid", "20",
            "--label", "l"]  # fmt: skip
    assert esfilter.main(args) == 2
    assert "must run as root" in capsys.readouterr().err


def test_filter_main_as_root_refuses_folders_root_does_not_own(
    root_side: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    if os.getuid() == 0:
        pytest.skip("files made by root are trusted")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    paths, out = root_side
    fifo = out.parent / "eslogger.fifo"
    args = ["--paths", str(paths), "--fifo", str(fifo), "--out", str(out), "--uid", "501",
            "--gid", "20", "--label", "honeyjar.tripwire.eslogger"]  # fmt: skip
    assert esfilter.main(args) == 1
    assert "must be owned by uid 0" in capsys.readouterr().err
    assert stat.S_ISFIFO(fifo.lstat().st_mode)
    assert not (out / esfilter.EVENTS).exists()


#: What the filter may import: it runs under Apple's Python 3.9 with no site-packages.
FILTER_IMPORTS = {
    "__future__", "argparse", "collections.abc", "contextlib", "datetime", "hashlib", "json",
    "os", "pathlib", "select", "stat", "subprocess", "sys", "time",
}  # fmt: skip


def test_filter_is_standalone_python39() -> None:
    source = Path(esfilter.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 9))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported.add(node.module or "")
    assert imported <= FILTER_IMPORTS
    # Python 3.10+ only: datetime.UTC, slots dataclasses, zip(strict=...), match.
    assert "datetime.UTC" not in source
    assert "from datetime import UTC" not in source
    assert "strict=" not in source
    assert not any(isinstance(node, ast.Match) for node in ast.walk(tree))


# --- parsing eslogger lines ---


def _source(home: Path, folder: Path | None = None) -> eslog.EsloggerSource:
    folder = folder or home / "events"
    folder.mkdir(parents=True, exist_ok=True)
    tail = eslog.LogTail(folder, home / ".honeyjar/tripwire/monitor/reader.json", home)
    source = eslog.EsloggerSource(tail, parent=lambda pid: "/bin/zsh" if pid == 4100 else None)
    source.watch({"token": home / TOKEN, "dotenv": home / DOTENV})
    return source


def test_eslogger_lines_become_decoy_events(decoy_home: Path) -> None:
    source = _source(decoy_home)
    events = source.events(line.encode() for line in _fixture_lines(decoy_home))
    summary = [(e.decoy_id, e.kind, e.process.exe if e.process else None) for e in events]
    assert summary == [
        ("token", "open", "/opt/homebrew/bin/node"),
        ("dotenv", "open", MDWORKER.exe),
        ("token", "copied", "/bin/cp"),
        ("dotenv", "copied", "/usr/bin/ditto"),
        ("token", "linked", "/bin/ln"),
        ("dotenv", "write", "/usr/bin/python3"),
        ("token", "moved", "/bin/mv"),
        ("dotenv", "missing", "/bin/rm"),
        ("token", "open", "/usr/bin/python3"),
    ]
    assert source.malformed == 1
    first = events[0]
    assert first.backend == "endpoint-security"
    assert first.time == datetime(2026, 12, 8, 10, 15, 30, 123456, tzinfo=UTC)
    assert first.process == ProcessInfo(
        pid=4242, name="node", exe="/opt/homebrew/bin/node", ppid=4100,
        parent_exe="/bin/zsh", responsible_pid=300, signing_id="", team_id=None,
        platform_binary=False,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-08T10:15:30Z", datetime(2026, 12, 8, 10, 15, 30, tzinfo=UTC)),
        ("2026-12-08T10:15:30", datetime(2026, 12, 8, 10, 15, 30, tzinfo=UTC)),
        ("2026-12-08T10:15:30.5+01:00", datetime(2026, 12, 8, 9, 15, 30, 500000, tzinfo=UTC)),
    ],
)
def test_parse_time(value: str, expected: datetime) -> None:
    assert eslog.parse_time(value) == expected


@pytest.mark.parametrize("value", [None, 12, "yesterday"])
def test_parse_time_falls_back_to_now(value: object) -> None:
    before = datetime.now(UTC)
    assert eslog.parse_time(value) >= before


def test_process_info_is_lenient() -> None:
    assert eslog.process_info("nope") is None
    assert eslog.process_info({"executable": {"path": "/bin/cat"}}) is None
    minimal = eslog.process_info({"audit_token": {"pid": 7}, "ppid": 1, "signing_id": None})
    assert minimal == ProcessInfo(pid=7, name="unknown", exe=None, ppid=1, signing_id="")
    assert eslog.parse_line(b'{"event": []}') is None
    assert eslog.parse_line(b'{"event": {"open": {"fflag": 1}}}') == []
    assert eslog.parse_line(b"\xff") is None


REAL_PARENT_EXE = eslog.parent_exe  # conftest blocks the module attributes in every test
REAL_LAUNCHCTL_PRINT = monitor.launchctl_print


def test_parent_exe_runs_ps(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout="/bin/zsh\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert REAL_PARENT_EXE(4100) == "/bin/zsh"
    assert calls == [["/bin/ps", "-o", "comm=", "-p", "4100"]]


# --- following the events log ---


def _append(path: Path, text: str) -> None:
    with path.open("a") as handle:
        handle.write(text)


def test_log_tail_follows_rotation_and_resumes(tmp_path: Path) -> None:
    home = tmp_path
    folder = tmp_path / "events"
    folder.mkdir()
    log = folder / esfilter.EVENTS
    state = home / ".honeyjar/tripwire/monitor/reader.json"
    tail = eslog.LogTail(folder, state, home)
    assert tail.lines() == []
    _append(log, "a\nb\npart")
    assert tail.lines() == [b"a", b"b"]
    assert tail.lines() == []  # the partial line waits for its newline
    _append(log, "ial\nc\n")
    log.rename(folder / (esfilter.EVENTS + ".1"))
    _append(log, "d\n")
    assert tail.lines() == [b"partial", b"c", b"d"]
    _append(log, "e\n")
    resumed = eslog.LogTail(folder, state, home)  # a restarted agent
    assert resumed.lines() == [b"e"]
    log.write_text("")  # truncated: start over
    _append(log, "f\n")
    assert resumed.lines() == [b"f"]
    assert state.stat().st_mode & 0o777 == 0o600


def test_source_read_waits_for_lines(tmp_path: Path) -> None:
    slept: list[float] = []
    folder = tmp_path / "events"
    folder.mkdir()
    tail = eslog.LogTail(folder, tmp_path / "state.json", tmp_path)
    source = eslog.EsloggerSource(tail, poll=0.01, sleep=slept.append)
    assert source.read(timeout=0) == []
    assert source.read(timeout=0.05) == []
    assert slept
    source.close()


# --- launchd files, install, uninstall, status, run ---

runner = CliRunner()


def _cli(*args: str, answers: str = "") -> Result:
    return runner.invoke(app, list(args), input=answers, env={"COLUMNS": "200"})


def _plain(result: Result) -> str:
    return Text.from_ansi(result.output).plain


def _tool(bin_dir: Path, venv: Path, *, mode: int = 0o755) -> Path:
    """A uv-style tool install: a script in ``bin_dir`` run by the Python in ``venv``."""
    python = venv / "bin/python"
    python.parent.mkdir(parents=True, exist_ok=True)
    python.write_text("")
    python.chmod(0o755)
    script = bin_dir / "honeyjar"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(f"#!{python}\nimport honeyjar\n")
    script.chmod(mode)
    return script


@pytest.fixture
def layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sandbox_home: Path) -> monitor.Layout:
    """A temporary root side, on a Mac with the Command Line Tools and honeyjar as a tool."""
    _tool(sandbox_home / ".local/bin", sandbox_home / ".local/share/uv/tools/honeyjar")
    found = monitor.Layout(
        root=tmp_path / "AppSupport/honeyjar",
        daemons=tmp_path / "LaunchDaemons",
        logs=tmp_path / "Logs/honeyjar",
    )
    monkeypatch.setattr(monitor, "LAYOUT", found)
    monkeypatch.setattr(monitor, "is_macos", lambda: True)
    monkeypatch.setattr(versions, "developer_dir", lambda: Path("/Library/Developer/CLT"))
    return found


@pytest.fixture
def planted(fake_home: Path) -> Path:
    result = _cli("tripwire", "plant", "--home", str(fake_home), "--apply", "--only",
                  "token-file,dotenv", answers="a\n")  # fmt: skip
    assert result.exit_code == 0, result.output
    assert {d.path for d in Registry.load(fake_home).active()} == {TOKEN, DOTENV}
    return fake_home


def _load(data: bytes) -> dict[str, Any]:
    loaded: dict[str, Any] = plistlib.loads(data)
    return loaded


def test_launchd_plists(layout: monitor.Layout, tmp_path: Path) -> None:
    eslogger = _load(monitor.eslogger_plist(layout))
    assert eslogger["Label"] == "honeyjar.tripwire.eslogger"
    assert eslogger["ProgramArguments"] == [
        "/usr/bin/eslogger", "open", "clone", "copyfile", "link", "rename", "unlink",
    ]  # fmt: skip
    assert eslogger["StandardOutPath"] == str(layout.fifo)
    assert eslogger["StandardErrorPath"] == str(layout.eslogger_log)
    assert eslogger["KeepAlive"] is True
    assert "UserName" not in eslogger  # a daemon: root
    filt = _load(monitor.filter_plist(layout, 501, 20))
    args = filt["ProgramArguments"]
    assert args[:5] == ["/usr/bin/python3", "-I", "-S", "-B", str(layout.script)]
    assert args[args.index("--uid") + 1] == "501"
    assert args[args.index("--out") + 1] == str(layout.events)
    assert args[args.index("--label") + 1] == eslogger["Label"]
    assert filt["Umask"] == 0o077
    # the root side runs only Apple's binaries and a root-owned script, nothing in a home
    assert not any(str(tmp_path / "home") in a for a in [*args, *eslogger["ProgramArguments"]])
    agent = _load(monitor.agent_plist("/opt/bin/honeyjar", tmp_path, None))
    assert agent["ProgramArguments"] == ["/opt/bin/honeyjar", "tripwire", "monitor", "run"]
    assert agent["Label"] == "honeyjar.tripwire.monitor"
    other = _load(monitor.agent_plist("/opt/bin/honeyjar", tmp_path, tmp_path))
    assert other["ProgramArguments"][-2:] == ["--home", str(tmp_path)]


def test_shell_path_hides_the_real_home(tmp_path: Path) -> None:
    assert monitor.shell_path(tmp_path / "a b/c", tmp_path) == "\"$HOME\"/'a b/c'"
    assert monitor.shell_path(Path("/Library/x y"), tmp_path) == "'/Library/x y'"


def test_install_dry_run_writes_nothing(planted: Path, layout: monitor.Layout) -> None:
    result = _cli("tripwire", "monitor", "install", "--home", str(planted))
    assert result.exit_code == 0, result.output
    text = _plain(result)
    assert "honeyjar never runs sudo or launchctl" in text
    assert "sudo /usr/bin/install -d -o root -g wheel -m 755" in text
    assert f"sudo /bin/launchctl bootstrap system {layout.plist('honeyjar.tripwire.eslogger')}" in (
        text
    )
    assert 'launchctl bootstrap gui/"$(id -u)"' in text
    assert (
        'launchctl bootout gui/"$(id -u)"/honeyjar.tripwire.monitor 2>/dev/null; '
        '/bin/launchctl bootstrap gui/"$(id -u)"'
    ) in text
    assert "sudo /bin/launchctl bootout system/honeyjar.tripwire.esfilter 2>/dev/null;" in text
    assert "The notification agent runs ~/.local/bin/honeyjar." in text
    assert "Full Disk Access" in text
    assert "Watching 2 decoy file(s)." in text
    assert "Dry run: nothing was written." in text
    assert not (planted / monitor.STAGING).exists()
    assert not monitor.agent_path(planted).exists()
    assert not layout.root.exists()


def test_install_apply_writes_only_your_files(planted: Path, layout: monitor.Layout) -> None:
    result = _cli("tripwire", "monitor", "install", "--home", str(planted), "--apply")
    assert result.exit_code == 0, result.output
    stage = planted / monitor.STAGING
    script = stage / "esfilter.py"
    assert script.read_bytes() == Path(esfilter.__file__).read_bytes()
    assert hashlib.sha256(script.read_bytes()).hexdigest()[:16] in _plain(result)
    listed = json.loads((stage / "decoy-paths.json").read_text())["paths"]
    assert listed == sorted(os.path.realpath(planted / rel) for rel in (DOTENV, TOKEN))
    decoy_text = (planted / TOKEN).read_text()
    assert decoy_text.strip() not in (stage / "decoy-paths.json").read_text()
    for name in ("esfilter.py", "decoy-paths.json", "honeyjar.tripwire.esfilter.plist",
                 "honeyjar.tripwire.eslogger.plist"):  # fmt: skip
        assert (stage / name).stat().st_mode & 0o777 == 0o600
    agent = monitor.agent_path(planted)
    assert agent.stat().st_mode & 0o777 == 0o644
    arguments = _load(agent.read_bytes())["ProgramArguments"]
    assert arguments[0] == str(Path.home().resolve() / ".local/bin/honeyjar")
    assert arguments[-2:] == ["--home", str(planted)]
    assert not layout.root.exists()  # the root side is left to the printed steps
    again = _cli("tripwire", "monitor", "install", "--home", str(planted), "--apply")
    assert again.exit_code == 0, again.output
    assert "Wrote 5 files." in _plain(again)


@pytest.mark.usefixtures("layout")
def test_install_refuses_a_symlinked_agent(planted: Path) -> None:
    agent = monitor.agent_path(planted)
    agent.parent.mkdir(parents=True)
    agent.symlink_to(planted / "elsewhere.plist")
    result = _cli("tripwire", "monitor", "install", "--home", str(planted), "--apply")
    assert result.exit_code == 2
    assert "symlink" in result.output


@pytest.mark.usefixtures("layout")
def test_install_without_decoys_warns(fake_home: Path) -> None:
    result = _cli("tripwire", "monitor", "install", "--home", str(fake_home))
    assert result.exit_code == 0
    assert "no watched decoys yet" in result.output


def test_find_tool(tmp_path: Path) -> None:
    me = tmp_path / "me"
    local = me / ".local/bin"
    missing = monitor.find_tool(me, {})
    assert missing == monitor.Tool(None, "honeyjar is not installed as a tool (looked in "
                                         "~/.local/bin)")  # fmt: skip
    env = {"UV_TOOL_BIN_DIR": str(tmp_path / "uv-bin"), "PIPX_BIN_DIR": "relative"}
    assert monitor.tool_dirs(me, env) == [tmp_path / "uv-bin", local]
    good = _tool(local, me / ".local/share/uv/tools/honeyjar")
    assert monitor.find_tool(me, {}) == monitor.Tool(good, None)
    # a broken one in an earlier folder is skipped for a good one later
    _tool(tmp_path / "uv-bin", me / "Desktop/honeyjar/.venv")
    assert monitor.find_tool(me, env) == monitor.Tool(good, None)
    good.chmod(0o644)  # not executable: not a candidate
    found = monitor.find_tool(me, env)
    assert found.path is None
    assert found.problem == f"{tmp_path / 'uv-bin/honeyjar'} runs Python from ~/Desktop, which " \
        "launchd jobs cannot use"  # fmt: skip


def test_tool_problems(tmp_path: Path) -> None:
    me = tmp_path / "me"
    local = me / ".local/bin"
    # the script itself, through a symlink, in a protected folder
    real = _tool(me / "Documents/code/.venv/bin", tmp_path / "py")
    local.mkdir(parents=True)
    (local / "honeyjar").symlink_to(real)
    assert monitor.tool_problem(local / "honeyjar", me) == (
        "~/.local/bin/honeyjar is in ~/Documents, which macOS privacy protection blocks for "
        "launchd jobs"
    )
    # the project's own venv, outside protected folders
    project = tmp_path / "src/honeyjar"
    (project / "pyproject.toml").parent.mkdir(parents=True)
    (project / "pyproject.toml").write_text("")
    script = _tool(tmp_path / "bin", project / ".venv")
    assert monitor.tool_problem(script, me) == (
        f"{script} runs from a project's virtual environment, not a tool install"
    )
    # an editable tool install whose source is in a protected folder
    venv = me / ".local/share/uv/tools/honeyjar"
    script = _tool(tmp_path / "bin2", venv)
    record = venv / "lib/python3.12/site-packages/honeyjar-0.1.0.dist-info/direct_url.json"
    record.parent.mkdir(parents=True)
    url = (me / "Downloads/a & b ♥/honeyjar").as_uri()
    assert "%20" in url
    assert monitor._editable_source(venv) is None  # no record yet
    record.write_text(json.dumps({"url": url, "dir_info": {"editable": True}}))
    assert monitor.tool_problem(script, me) == (f"{script} is an editable install from ~/Downloads")
    record.write_text(json.dumps({"url": url, "dir_info": {"editable": True}}))
    assert monitor._editable_source(venv) == str(me / "Downloads/a & b ♥/honeyjar")
    others: list[object] = [
        {"url": url, "dir_info": {}}, {"url": url, "dir_info": "x"}, [],
        {"url": "https://example.invalid/x", "dir_info": {"editable": True}},
    ]  # fmt: skip
    for other in others:
        record.write_text(json.dumps(other))
        assert monitor.tool_problem(script, me) is None
    # no shebang: nothing more to check
    (tmp_path / "plain").write_text("binary")
    assert monitor.tool_problem(tmp_path / "plain", me) is None


@pytest.mark.usefixtures("layout")
def test_install_needs_honeyjar_as_a_tool(planted: Path, sandbox_home: Path) -> None:
    tool = sandbox_home / ".local/bin/honeyjar"
    tool.unlink()
    for args in ((), ("--apply",)):
        result = _cli("tripwire", "monitor", "install", "--home", str(planted), *args)
        assert result.exit_code == 2
        text = " ".join(_plain(result).split())
        assert "honeyjar is not installed as a tool (looked in ~/.local/bin)" in text
        assert "uv tool install ." in text
        assert "pipx install ." in text
    assert not monitor.agent_path(planted).exists()
    assert not (planted / monitor.STAGING).exists()
    tool.symlink_to(_tool(sandbox_home / "Desktop/honeyjar/.venv/bin", sandbox_home / "py"))
    result = _cli("tripwire", "monitor", "install", "--home", str(planted), "--apply")
    assert result.exit_code == 2
    assert "is in ~/Desktop, which macOS privacy protection blocks" in " ".join(
        _plain(result).split()
    )


def test_monitor_needs_macos_and_command_line_tools(
    fake_home: Path, layout: monitor.Layout, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(versions, "developer_dir", lambda: None)
    result = _cli("tripwire", "monitor", "install", "--home", str(fake_home))
    assert result.exit_code == 2
    assert "xcode-select --install" in result.output
    monkeypatch.setattr(monitor, "is_macos", lambda: False)
    for command in ("install", "uninstall", "status", "run"):
        result = _cli("tripwire", "monitor", command, "--home", str(fake_home))
        assert result.exit_code == 2
        assert "macOS only" in result.output
    assert not layout.root.exists()


def test_uninstall(planted: Path, layout: monitor.Layout) -> None:
    _cli("tripwire", "monitor", "install", "--home", str(planted), "--apply")
    dry = _plain(_cli("tripwire", "monitor", "uninstall", "--home", str(planted)))
    assert 'launchctl bootout gui/"$(id -u)"/honeyjar.tripwire.monitor' in dry
    assert "sudo /bin/launchctl bootout system/honeyjar.tripwire.eslogger" in dry
    assert f"sudo /bin/rm -rf {layout.root} {layout.logs}" in dry
    assert "Dry run: nothing was removed." in dry
    assert monitor.agent_path(planted).exists()
    applied = _cli("tripwire", "monitor", "uninstall", "--home", str(planted), "--apply")
    assert applied.exit_code == 0, applied.output
    assert "Removed 2 item(s)." in _plain(applied)
    assert not monitor.agent_path(planted).exists()
    assert not (planted / monitor.STAGING).exists()
    assert (planted / TOKEN).exists()  # decoys stay until `tripwire remove`
    assert "  none" in _plain(_cli("tripwire", "monitor", "uninstall", "--home", str(planted)))


LAUNCHCTL_RUNNING = "system/x = {\n\tstate = running\n\tpid = 547\n\t\tstate = active\n}\n"


def test_parse_launchctl() -> None:
    assert monitor.parse_launchctl(LAUNCHCTL_RUNNING) == {"state": "running", "pid": "547"}


def _install_root_side(home: Path, layout: monitor.Layout) -> None:
    """What the printed root steps leave behind (owned by us in tests)."""
    layout.events.mkdir(parents=True)
    layout.logs.mkdir(parents=True)
    layout.daemons.mkdir(parents=True)
    layout.script.write_bytes(monitor.filter_script())
    layout.plist(monitor.ESLOGGER_LABEL).write_bytes(monitor.eslogger_plist(layout))
    layout.plist(monitor.FILTER_LABEL).write_bytes(
        monitor.filter_plist(layout, os.getuid(), os.getgid())
    )
    layout.paths.write_bytes(monitor.path_list(monitor.watched_files(home)))


def _heartbeat(home: Path, layout: monitor.Layout, **changes: Any) -> None:
    data = {
        "started": "2026-12-08T09:00:00Z", "updated": "2026-12-08T10:00:00Z", "lines": 5000,
        "matched": 0, "problem": None, "paths": 2,
        "paths_sha256": hashlib.sha256(monitor.path_list(monitor.watched_files(home))).hexdigest(),
    }  # fmt: skip
    data.update(changes)
    (layout.events / esfilter.STATUS).write_text(json.dumps(data))


NOW = datetime(2026, 12, 8, 10, 0, 30, tzinfo=UTC)


def _status(
    home: Path, layout: monitor.Layout, jobs: dict[str, dict[str, str] | None] | None = None
) -> dict[str, monitor.Check]:
    running = {"state": "running", "pid": "10"}
    jobs = jobs or {}
    checks = monitor.check_status(
        home, layout, os.getuid(), os.getgid(), now=NOW, owner=os.getuid(),
        launchctl=lambda target: jobs.get(target.rsplit("/", 1)[-1], running),
    )  # fmt: skip
    return {c.name: c for c in checks}


def test_status_all_good(planted: Path, layout: monitor.Layout) -> None:
    _install_root_side(planted, layout)
    _heartbeat(planted, layout)
    checks = _status(planted, layout)
    assert {name: c.ok for name, c in checks.items()} == dict.fromkeys(checks, True)
    assert checks["decoy list"].detail == "2 watched decoy(s), up to date"
    assert checks["filter heartbeat"].detail == (
        "5,000 events read, 0 about decoys, updated 30s ago (every 30s, and within 1s of a "
        "decoy event)"
    )
    assert checks["Full Disk Access for /usr/bin/eslogger"].detail == "granted: events are arriving"


def test_status_finds_missing_full_disk_access(planted: Path, layout: monitor.Layout) -> None:
    _install_root_side(planted, layout)
    _heartbeat(planted, layout, lines=0)
    fda = "Full Disk Access for /usr/bin/eslogger"
    assert _status(planted, layout)[fda].ok is False  # running 1 h with no events
    assert "probably missing" in _status(planted, layout)[fda].detail
    layout.eslogger_log.write_text("ERROR: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED\n")
    check = _status(planted, layout)[fda]
    assert (check.ok, check.detail) == (False, "missing: Endpoint Security refused eslogger")
    assert check.fix is not None
    assert "kickstart -k system/honeyjar.tripwire.eslogger" in check.fix
    layout.eslogger_log.write_text("eslogger: must be run as root\n")
    assert _status(planted, layout)[fda].ok is None
    layout.eslogger_log.write_text("")
    _heartbeat(planted, layout, lines=0, started="2026-12-08T10:00:00Z")
    assert _status(planted, layout)[fda].detail == "unknown"


def test_status_problems(planted: Path, layout: monitor.Layout) -> None:
    checks = _status(planted, layout, {"honeyjar.tripwire.eslogger": None})
    assert checks["filter script"].detail == "missing"
    assert checks["eslogger daemon"].detail == "not loaded"
    assert checks["filter heartbeat"].ok is False
    assert checks["decoy list"].ok is None
    _install_root_side(planted, layout)
    layout.script.write_text("# changed\n")
    layout.plist(monitor.FILTER_LABEL).chmod(0o666)
    stopped = {"state": "not running", "last exit code": "78: EX_CONFIG"}
    _heartbeat(planted, layout, updated="2026-12-08T09:50:00Z")
    checks = _status(planted, layout, {"honeyjar.tripwire.esfilter": stopped})
    assert checks["filter script"].detail == "differs from what this honeyjar version installs"
    assert "only root can change" in checks["filter daemon file"].detail
    assert checks["filter daemon"].detail == (
        "not running, last exit 78: launchd could not set the job up, often a missing or "
        "unreadable file (EX_CONFIG)"
    )
    assert checks["filter daemon"].fix == (
        f"sudo /bin/launchctl bootstrap system {layout.plist(monitor.FILTER_LABEL)} "
        f"(log: {layout.filter_log})"
    )
    assert checks["filter heartbeat"].detail == "updated 10 min ago"
    _heartbeat(planted, layout, problem="path list: bad", paths_sha256="0" * 64)
    checks = _status(planted, layout)
    assert checks["filter heartbeat"].detail == "path list: bad"
    assert checks["decoy list"].detail == "the filter's copy is out of date"
    assert "step it prints" in (checks["decoy list"].fix or "")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("126", "126: launchd found the program but was not allowed to run it. For a program "
                "in ~/Desktop, ~/Documents or ~/Downloads, macOS privacy protection blocks it"),
        ("127: something", "127: launchd could not find the program"),
        ("300", "300"),
        ("(never exited)", "(never exited)"),
    ],
)  # fmt: skip
def test_explain_exit(value: str, expected: str) -> None:
    assert monitor.explain_exit(value) == expected


def test_job_detail() -> None:
    fresh = monitor._job("x", {"state": "running", "pid": "5", "last exit code": "(never exited)"},
                         "fix")  # fmt: skip
    assert (fresh.ok, fresh.detail, fresh.fix) == (True, "running, pid 5", None)
    killed = monitor._job("x", {"state": "spawn scheduled", "last exit code": "1",
                                "last terminating signal": "Killed: 9"}, "fix")  # fmt: skip
    assert killed.detail == ("spawn scheduled, last exit 1: the program failed; its log says why, "
                             "last stopped by Killed: 9")  # fmt: skip
    assert killed.fix == "fix"


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(-3, "0s ago"), (4.7, "4s ago"), (119, "119s ago"), (630, "10 min ago"), (7300, "2 h ago")],
)
def test_ago(seconds: float, expected: str) -> None:
    assert monitor.ago(seconds) == expected


def test_status_explains_a_blocked_agent(
    planted: Path, layout: monitor.Layout, sandbox_home: Path
) -> None:
    _install_root_side(planted, layout)
    _heartbeat(planted, layout)
    blocked = _tool(sandbox_home / "Desktop/honeyjar/.venv/bin", sandbox_home / "py")
    agent = monitor.agent_path(planted)
    agent.parent.mkdir(parents=True)
    agent.write_bytes(monitor.agent_plist(str(blocked), planted, planted))
    spawn = {"state": "spawn scheduled", "last exit code": "126"}
    checks = _status(planted, layout, {"honeyjar.tripwire.monitor": spawn})
    assert "macOS privacy protection blocks it" in checks["notification agent"].detail
    assert (checks["notification agent"].fix or "").endswith(
        f"(log: {planted / monitor.STAGING / 'agent.log'})"
    )
    program = checks["notification agent program"]
    assert program.ok is False
    assert program.detail == (
        "~/Desktop/honeyjar/.venv/bin/honeyjar is in ~/Desktop, which macOS privacy protection "
        "blocks for launchd jobs"
    )
    assert "uv tool install ." in (program.fix or "")
    assert "launchctl bootout gui/" in (program.fix or "")
    agent.write_bytes(monitor.agent_plist(str(sandbox_home / "gone/honeyjar"), planted, planted))
    assert _status(planted, layout)["notification agent program"].detail == (
        "~/gone/honeyjar does not exist"
    )
    agent.write_bytes(monitor.agent_plist(
        str(sandbox_home / ".local/bin/honeyjar"), planted, planted))  # fmt: skip
    assert "notification agent program" not in _status(planted, layout)
    agent.write_bytes(b"not a plist")
    assert "notification agent program" not in _status(planted, layout)


def test_status_without_decoys(fake_home: Path, layout: monitor.Layout) -> None:
    checks = _status(fake_home, layout)
    assert checks["decoy list"].detail == "no watched decoys planted"


@pytest.mark.usefixtures("layout")
def test_status_cli(planted: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(monitor, "launchctl_print", lambda _target: None)
    result = _cli("tripwire", "monitor", "status", "--home", str(planted))
    assert result.exit_code == 1
    text = _plain(result)
    assert "problem  eslogger daemon: not loaded" in text
    assert "fix: sudo /bin/launchctl bootstrap system" in text
    monkeypatch.setattr(monitor, "check_status",
                        lambda *_a, **_k: [monitor.Check("x", True, "fine")])  # fmt: skip
    good = _cli("tripwire", "monitor", "status", "--home", str(planted))
    assert good.exit_code == 0
    assert "ok       x: fine" in _plain(good)


def test_launchctl_print_runs_launchctl(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        code = 0 if argv[-1] == "system/loaded" else 113
        return subprocess.CompletedProcess(argv, code, stdout=LAUNCHCTL_RUNNING, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert REAL_LAUNCHCTL_PRINT("system/loaded") == {"state": "running", "pid": "547"}
    assert REAL_LAUNCHCTL_PRINT("system/missing") is None
    assert calls[0] == ["/bin/launchctl", "print", "system/loaded"]


def test_open_source(fake_home: Path, layout: monitor.Layout) -> None:
    assert monitor.open_source(fake_home, layout) is None
    layout.events.mkdir(parents=True)
    assert isinstance(monitor.open_source(fake_home, layout), eslog.EsloggerSource)


def test_monitor_run_alerts_end_to_end(
    planted: Path, layout: monitor.Layout, monkeypatch: pytest.MonkeyPatch,
    notifications: list[list[str]],
) -> None:  # fmt: skip
    layout.events.mkdir(parents=True)
    (layout.events / esfilter.EVENTS).write_text("\n".join(_fixture_lines(planted)) + "\n")

    def stop(_seconds: float) -> None:
        raise KeyboardInterrupt

    def source(home: Path, found: monitor.Layout) -> eslog.EsloggerSource:
        tail = eslog.LogTail(found.events, home / monitor.READER_STATE, home)
        return eslog.EsloggerSource(tail, parent=lambda pid: "/bin/zsh" if pid == 4100 else None,
                                    sleep=stop)  # fmt: skip

    monkeypatch.setattr(monitor, "open_source", source)
    result = _cli("tripwire", "monitor", "run", "--home", str(planted))
    assert result.exit_code == 0, result.output
    text = _plain(result)
    token = f"token-file:~/{TOKEN}"
    expected = (
        f"{token} opened (Endpoint Security), node pid 4242 (/opt/homebrew/bin/node), "
        "signing ID unsigned, parent pid 4100 (/bin/zsh), responsible pid 300"
    )
    assert expected in text
    assert text.rstrip().endswith("Stopped.")
    logged = AlertLog(planted).read()
    assert [a.event for a in logged] == [
        "open", "open", "copied", "copied", "linked", "write", "moved", "missing", "open",
    ]  # fmt: skip
    [spotlight] = [a for a in logged if a.ignored]
    assert spotlight.ignored == "benign reader com.apple.mdworker_shared (Spotlight)"
    assert spotlight.process is not None
    assert spotlight.process["platform_binary"] is True
    assert len(notifications) == 8
    assert all(a.backend == "endpoint-security" for a in logged)
    # A restarted agent does not alert twice.
    again = _cli("tripwire", "monitor", "run", "--home", str(planted))
    assert again.exit_code == 0
    assert len(AlertLog(planted).read()) == 9


@pytest.mark.usefixtures("layout")
def test_monitor_run_needs_the_root_side(fake_home: Path) -> None:
    result = _cli("tripwire", "monitor", "run", "--home", str(fake_home))
    assert result.exit_code == 2
    assert "not installed" in result.output


def test_watch_on_macos_points_to_monitor(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(core, "inotify_or_none", lambda: None)
    result = _cli("tripwire", "watch", "--home", str(fake_home))
    assert result.exit_code == 2
    assert "honeyjar tripwire monitor install" in _plain(result)


def test_detection_line_on_macos(fake_home: Path, layout: monitor.Layout) -> None:
    assert "install live monitoring" in cli._detection_line(fake_home, "darwin")
    layout.events.mkdir(parents=True)
    assert "live monitoring with Endpoint Security" in cli._detection_line(fake_home, "darwin")


@pytest.mark.usefixtures("layout")
def test_install_output_never_shows_the_real_home(sandbox_home: Path) -> None:
    result = _cli("tripwire", "monitor", "install")
    assert result.exit_code == 0, result.output
    assert str(sandbox_home.resolve()) not in result.output
    assert str(sandbox_home) not in result.output
    assert '"$HOME"/.honeyjar/tripwire/monitor/esfilter.py' in _plain(result)
    assert "~/Library/LaunchAgents/honeyjar.tripwire.monitor.plist" in _plain(result)
