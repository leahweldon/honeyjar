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
import re
import stat
import subprocess
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from honeyjar.tripwire import benign, esfilter, eslog
from honeyjar.tripwire.alerts import AccessEvent, Alert, ProcessInfo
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


REAL_PARENT_EXE = eslog.parent_exe  # conftest blocks the module attribute in every test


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
