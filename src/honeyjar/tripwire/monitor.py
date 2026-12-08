"""Live tripwire monitoring on macOS: launchd files, install and uninstall steps, status.

Three launchd jobs:

- **eslogger** (root daemon): ``/usr/bin/eslogger`` writes open, clone,
  copyfile, link, rename and unlink events for the whole system to a
  root-only FIFO. It is a job of its own so that it is its own responsible
  process for Full Disk Access (``man eslogger``); started by another
  process, that parent would need the grant instead.
- **esfilter** (root daemon): :mod:`honeyjar.tripwire.esfilter` under
  Apple's ``/usr/bin/python3`` reads the FIFO and keeps the lines that name a
  decoy, in a log only the user can read.
- **monitor** (user agent): ``honeyjar tripwire monitor run`` parses those
  lines, skips benign readers, logs alerts and notifies.

honeyjar never runs sudo or launchctl here. ``install`` and ``uninstall``
write and remove the user's own files and print the root steps.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import plistlib
import re
import shlex
import stat
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from honeyjar.models import PathView
from honeyjar.tripwire import esfilter
from honeyjar.tripwire.eslog import SUBSCRIBED, EsloggerSource, LogTail
from honeyjar.tripwire.registry import TRIPWIRE_DIR, Registry

ESLOGGER = "/usr/bin/eslogger"
SYSTEM_PYTHON = "/usr/bin/python3"
LAUNCHCTL = "/bin/launchctl"
ESLOGGER_LABEL = "honeyjar.tripwire.eslogger"
FILTER_LABEL = "honeyjar.tripwire.esfilter"
AGENT_LABEL = "honeyjar.tripwire.monitor"
STAGING = TRIPWIRE_DIR / "monitor"
READER_STATE = STAGING / "reader.json"
THROTTLE = 30  # seconds between launchd restarts
STALE = 3 * esfilter.HEARTBEAT
NO_EVENTS_AFTER = 120  # seconds without any eslogger line before blaming Full Disk Access

#: eslogger stderr text that means Endpoint Security refused the client (wording unverified).
NOT_PERMITTED = re.compile(r"not[ _]permitted|full disk access|\bTCC\b", re.IGNORECASE)
NOT_ROOT = re.compile(r"not[ _]privileged|super-?user|must be run as root", re.IGNORECASE)

FDA_GRANT = (
    "System Settings > Privacy & Security > Full Disk Access: click +, press Cmd-Shift-G, "
    f"type {ESLOGGER}, add it and turn it on."
)
FDA_STEPS = (
    f"{FDA_GRANT} Then restart the daemon: sudo {LAUNCHCTL} kickstart -k system/{ESLOGGER_LABEL}"
)


@dataclass(frozen=True)
class Layout:
    """Where the root side lives. Tests use a temporary one."""

    root: Path = Path("/Library/Application Support/honeyjar")
    daemons: Path = Path("/Library/LaunchDaemons")
    logs: Path = Path("/Library/Logs/honeyjar")

    @property
    def fifo(self) -> Path:
        return self.root / "eslogger.fifo"

    @property
    def script(self) -> Path:
        return self.root / "esfilter.py"

    @property
    def paths(self) -> Path:
        return self.root / "decoy-paths.json"

    @property
    def events(self) -> Path:
        return self.root / "events"

    @property
    def eslogger_log(self) -> Path:
        return self.logs / "eslogger.log"

    @property
    def filter_log(self) -> Path:
        return self.logs / "esfilter.log"

    def plist(self, label: str) -> Path:
        return self.daemons / f"{label}.plist"


LAYOUT = Layout()


def is_macos() -> bool:
    return sys.platform == "darwin"


# --- files ---------------------------------------------------------------------------


def watched_files(home: Path) -> list[Path]:
    """The decoys a live monitor watches: whole decoy files, as in ``tripwire watch``."""
    return [d.file(home) for d in Registry.load(home).active() if d.watched]


def path_list(paths: Iterable[Path]) -> bytes:
    """The root-owned decoy path list: resolved paths only, never contents."""
    return esfilter.dump_paths([os.path.realpath(p) for p in paths])


def filter_script() -> bytes:
    return Path(esfilter.__file__).read_bytes()


def _plist(data: dict[str, Any]) -> bytes:
    return plistlib.dumps(data, sort_keys=True)


def eslogger_plist(layout: Layout) -> bytes:
    return _plist({
        "Label": ESLOGGER_LABEL,
        "ProgramArguments": [ESLOGGER, *SUBSCRIBED],
        "StandardOutPath": str(layout.fifo),
        "StandardErrorPath": str(layout.eslogger_log),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": THROTTLE,
    })  # fmt: skip


def filter_plist(layout: Layout, uid: int, gid: int) -> bytes:
    return _plist({
        "Label": FILTER_LABEL,
        "ProgramArguments": [
            SYSTEM_PYTHON, "-I", "-S", "-B", str(layout.script),
            "--paths", str(layout.paths), "--fifo", str(layout.fifo),
            "--out", str(layout.events), "--uid", str(uid), "--gid", str(gid),
            "--label", ESLOGGER_LABEL, "--err-log", str(layout.eslogger_log),
        ],
        "StandardErrorPath": str(layout.filter_log),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": THROTTLE,
        "Umask": 0o077,
    })  # fmt: skip


def agent_path(home: Path) -> Path:
    return home / "Library/LaunchAgents" / f"{AGENT_LABEL}.plist"


def agent_plist(executable: str, home: Path, home_arg: Path | None) -> bytes:
    arguments = [executable, "tripwire", "monitor", "run"]
    if home_arg is not None:
        arguments += ["--home", str(home_arg)]
    return _plist({
        "Label": AGENT_LABEL,
        "ProgramArguments": arguments,
        "StandardErrorPath": str(home / STAGING / "agent.log"),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": THROTTLE,
    })  # fmt: skip


# --- the agent's honeyjar ------------------------------------------------------------------

#: Folders macOS privacy protection (TCC) keeps launchd jobs out of: a program
#: there fails to start with exit code 126.
PROTECTED = ("Desktop", "Documents", "Downloads")
TOOL_ENV = ("UV_TOOL_BIN_DIR", "PIPX_BIN_DIR", "XDG_BIN_HOME")
TOOL_INSTALL = (
    "Install honeyjar as a tool, outside ~/Desktop, ~/Documents and ~/Downloads: from your "
    "checkout run `uv tool install .` (or `pipx install .`), not --editable. Check that "
    "`~/.local/bin/honeyjar --version` works, then run "
    "`honeyjar tripwire monitor install --apply` again."
)


def protected_folder(path: Path | str, real_home: Path) -> str | None:
    """``~/Desktop`` (or Documents, Downloads) if ``path`` resolves inside one."""
    resolved = Path(os.path.realpath(path))
    for name in PROTECTED:
        folder = Path(os.path.realpath(real_home / name))
        if resolved == folder or folder in resolved.parents:
            return f"~/{name}"
    return None


def tool_dirs(real_home: Path, env: Mapping[str, str]) -> list[Path]:
    """Where uv and pipx put tool commands: their settings, then ``~/.local/bin``."""
    found: list[Path] = []
    for folder in [*(Path(env[k]) for k in TOOL_ENV if env.get(k)), real_home / ".local/bin"]:
        if folder.is_absolute() and folder not in found:
            found.append(folder)
    return found


def _interpreter(script: Path) -> Path | None:
    with contextlib.suppress(OSError):
        with script.open("rb") as handle:
            first = handle.readline(4096)
        if first.startswith(b"#!"):
            words = first[2:].strip().split()
            if words:
                return Path(os.fsdecode(words[0]))
    return None


def _editable_source(venv: Path) -> str | None:
    """The source folder of an editable honeyjar install in ``venv``, if it is one."""
    for record in venv.glob("lib/python*/site-packages/honeyjar-*.dist-info/direct_url.json"):
        with contextlib.suppress(OSError, ValueError):
            data = json.loads(record.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("dir_info"), dict):
                continue
            url = data.get("url")
            if data["dir_info"].get("editable") and isinstance(url, str):
                parsed = urlparse(url)
                if parsed.scheme == "file":
                    return unquote(parsed.path)
    return None


def tool_problem(script: Path, real_home: Path) -> str | None:
    """Why launchd cannot (or should not) run this honeyjar, or None if it can."""
    shown = PathView(real_home, real_home).show(script)
    where = protected_folder(script, real_home)
    if where:
        return f"{shown} is in {where}, which macOS privacy protection blocks for launchd jobs"
    interpreter = _interpreter(script)
    if interpreter is None:
        return None
    where = protected_folder(interpreter, real_home)
    if where:
        return f"{shown} runs Python from {where}, which launchd jobs cannot use"
    venv = interpreter.parent.parent
    if (venv.parent / "pyproject.toml").exists():
        return f"{shown} runs from a project's virtual environment, not a tool install"
    source = _editable_source(venv)
    if source and protected_folder(source, real_home):
        return f"{shown} is an editable install from {protected_folder(source, real_home)}"
    return None


@dataclass(frozen=True)
class Tool:
    path: Path | None
    problem: str | None


def find_tool(real_home: Path, env: Mapping[str, str]) -> Tool:
    """The honeyjar command the launchd agent should run: an installed tool launchd can start."""
    problems = []
    for folder in tool_dirs(real_home, env):
        candidate = folder / "honeyjar"
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            continue
        problem = tool_problem(candidate, real_home)
        if problem is None:
            return Tool(candidate, None)
        problems.append(problem)
    if problems:
        return Tool(None, problems[0])
    places = ", ".join(PathView(real_home, real_home).show(f) for f in tool_dirs(real_home, env))
    return Tool(None, f"honeyjar is not installed as a tool (looked in {places})")


# --- install and uninstall ---------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    what: str
    command: str | None = None  # None: something to do by hand


@dataclass
class Plan:
    """What install or uninstall does: user files it writes or removes, and root steps."""

    write: dict[Path, tuple[bytes, int]] = field(default_factory=dict)  # data, mode
    remove: list[Path] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)


def _q(path: Path | str) -> str:
    return shlex.quote(str(path))


def shell_path(path: Path, real_home: Path | None = None) -> str:
    """``path`` for a printed shell command; under the real home as ``"$HOME"/...``."""
    real_home = real_home or Path.home().resolve()
    with contextlib.suppress(ValueError):
        return '"$HOME"/' + _q(path.relative_to(real_home).as_posix())
    return _q(path)


GUI = 'gui/"$(id -u)"'


def plan_install(
    home: Path,
    layout: Layout,
    uid: int,
    gid: int,
    executable: str,
    home_arg: Path | None,
    *,
    shell: Callable[[Path], str] = _q,
) -> Plan:
    stage = home / STAGING
    staged = {
        stage / "esfilter.py": filter_script(),
        stage / "decoy-paths.json": path_list(watched_files(home)),
        stage / f"{FILTER_LABEL}.plist": filter_plist(layout, uid, gid),
        stage / f"{ESLOGGER_LABEL}.plist": eslogger_plist(layout),
    }
    install = "sudo /usr/bin/install -o root -g wheel"
    names = list(staged)
    agent = agent_path(home)
    steps = [
        Step("Create honeyjar's root-owned folders",
             f"sudo /usr/bin/install -d -o root -g wheel -m 755 {_q(layout.root)} "
             f"{_q(layout.events)} {_q(layout.logs)}"),
        Step("Install the filter (runs as root)",
             f"{install} -m 644 {shell(names[0])} {_q(layout.script)}"),
        Step("Install the decoy path list (root-only; paths, never contents)",
             f"{install} -m 600 {shell(names[1])} {_q(layout.paths)}"),
        Step("Install the two launch daemons",
             f"{install} -m 644 {shell(names[2])} {_q(layout.plist(FILTER_LABEL))} && "
             f"{install} -m 644 {shell(names[3])} {_q(layout.plist(ESLOGGER_LABEL))}"),
        Step("Start the filter (restarts it if it is running)",
             f"sudo {LAUNCHCTL} bootout system/{FILTER_LABEL} 2>/dev/null; "
             f"sudo {LAUNCHCTL} bootstrap system {_q(layout.plist(FILTER_LABEL))}"),
        Step(f"Give {ESLOGGER} Full Disk Access. {FDA_GRANT}"),
        Step("Start eslogger (restarts it if it is running)",
             f"sudo {LAUNCHCTL} bootout system/{ESLOGGER_LABEL} 2>/dev/null; "
             f"sudo {LAUNCHCTL} bootstrap system {_q(layout.plist(ESLOGGER_LABEL))}"),
        Step("Start the notification agent (as you, no sudo; restarts it if it is running)",
             f"{LAUNCHCTL} bootout {GUI}/{AGENT_LABEL} 2>/dev/null; "
             f"{LAUNCHCTL} bootstrap {GUI} {shell(agent)}"),
    ]  # fmt: skip
    write = {path: (data, 0o600) for path, data in staged.items()}
    write[agent] = (agent_plist(executable, home, home_arg), 0o644)
    return Plan(write=write, steps=steps)


def plan_uninstall(home: Path, layout: Layout) -> Plan:
    steps = [
        Step("Stop the notification agent (as you, no sudo)",
             f"{LAUNCHCTL} bootout {GUI}/{AGENT_LABEL}"),
        Step("Stop the daemons",
             f"sudo {LAUNCHCTL} bootout system/{ESLOGGER_LABEL}; "
             f"sudo {LAUNCHCTL} bootout system/{FILTER_LABEL}"),
        Step("Remove the daemons and honeyjar's root folders",
             f"sudo /bin/rm -f {_q(layout.plist(ESLOGGER_LABEL))} "
             f"{_q(layout.plist(FILTER_LABEL))} && "
             f"sudo /bin/rm -rf {_q(layout.root)} {_q(layout.logs)}"),
        Step(f"Remove {ESLOGGER} from System Settings > Privacy & Security > Full Disk Access "
             "unless something else needs it."),
    ]  # fmt: skip
    remove = [p for p in (agent_path(home), home / STAGING) if os.path.lexists(p)]
    return Plan(remove=remove, steps=steps)


def hashes(plan: Plan) -> dict[Path, str]:
    return {path: hashlib.sha256(data).hexdigest() for path, (data, _) in plan.write.items()}


# --- status -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool | None  # None: unknown
    detail: str
    fix: str | None = None


def launchctl_print(target: str) -> dict[str, str] | None:
    """``launchctl print <target>`` as key/value pairs, or None if the job is not loaded.

    Reading a job's state needs no root. Tests replace this.
    """
    try:
        done = subprocess.run(  # noqa: S603 - fixed program, fixed label
            [LAUNCHCTL, "print", target], stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=5, check=False,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return parse_launchctl(done.stdout)


def parse_launchctl(text: str) -> dict[str, str]:
    """Top-level ``key = value`` lines of ``launchctl print`` (one tab deep)."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("\t") and not line.startswith("\t\t") and " = " in line:
            key, _, value = line.strip().partition(" = ")
            found.setdefault(key, value)
    return found


#: What a launchd job's last exit code usually means.
EXIT_CODES = {
    1: "the program failed; its log says why",
    2: "honeyjar stopped with an error (for example, a missing setup step); its log says why",
    64: "it was started with wrong arguments (EX_USAGE)",
    77: "permission denied (EX_NOPERM)",
    78: "launchd could not set the job up, often a missing or unreadable file (EX_CONFIG)",
    126: "launchd found the program but was not allowed to run it. For a program in "
    "~/Desktop, ~/Documents or ~/Downloads, macOS privacy protection blocks it",
    127: "launchd could not find the program",
}


def explain_exit(value: str) -> str:
    """``launchctl print``'s last exit code in plain words, if it is a known one."""
    match = re.match(r"-?\d+", value.strip())
    if match is None:
        return value
    code = int(match.group())
    meaning = EXIT_CODES.get(code)
    return f"{code}: {meaning}" if meaning else value


def _job(name: str, info: dict[str, str] | None, fix: str, log: str | None = None) -> Check:
    if info is None:
        return Check(name, False, "not loaded", fix)
    state = info.get("state", "unknown")
    running = state == "running"
    detail = f"{state}, pid {info['pid']}" if "pid" in info else state
    exited = info.get("last exit code", "")
    if exited and not exited.startswith("("):  # "(never exited)"
        detail += f", last exit {explain_exit(exited)}"
    if "last terminating signal" in info:
        detail += f", last stopped by {info['last terminating signal']}"
    if not running and log:
        fix = f"{fix} (log: {log})"
    return Check(name, running, detail, None if running else fix)


def _agent_program(home: Path, real_home: Path, reload: str) -> Check | None:
    """A problem with the program the installed agent runs, or None if it looks fine."""
    try:
        arguments = plistlib.loads(agent_path(home).read_bytes()).get("ProgramArguments")
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    if not isinstance(arguments, list) or not arguments or not isinstance(arguments[0], str):
        return None
    program = Path(arguments[0])
    if not program.is_file():
        problem: str | None = f"{PathView(real_home, real_home).show(program)} does not exist"
    else:
        problem = tool_problem(program, real_home)
    if problem is None:
        return None
    return Check("notification agent program", False, problem, f"{TOOL_INSTALL} Then {reload}")


def _installed(name: str, path: Path, expected: bytes | None, fix: str, owner: int) -> Check:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return Check(name, False, "missing", fix)
    except OSError as exc:
        return Check(name, None, f"cannot check ({exc.strerror})")
    if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        return Check(name, False, "not a root-owned file that only root can change", fix)
    if expected is not None:
        try:
            if path.read_bytes() != expected:
                return Check(name, False, "differs from what this honeyjar version installs", fix)
        except OSError:
            return Check(name, None, "installed, content not readable")
    return Check(name, True, "installed, root-owned")


def _tail(path: Path, size: int = 8192) -> str | None:
    try:
        with path.open("rb") as handle:
            handle.seek(max(0, path.stat().st_size - size))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return None


def _count(value: Any) -> str:
    return f"{value:,}" if isinstance(value, int) else "0"


def _age(text: Any, now: datetime) -> float | None:
    if not isinstance(text, str):
        return None
    try:
        then = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None
    return (now - then).total_seconds()


def ago(seconds: float) -> str:
    """``4s ago``, ``12 min ago``, ``3 h ago``."""
    seconds = max(int(seconds), 0)
    if seconds < 120:
        return f"{seconds}s ago"
    if seconds < 2 * 3600:
        return f"{seconds // 60} min ago"
    return f"{seconds // 3600} h ago"


def check_status(
    home: Path,
    layout: Layout,
    uid: int,
    gid: int,
    *,
    launchctl: Callable[[str], dict[str, str] | None] | None = None,
    now: datetime | None = None,
    shell: Callable[[Path], str] = _q,
    owner: int = 0,
    real_home: Path | None = None,
) -> list[Check]:
    """Everything ``monitor status`` reports, without root."""
    show = launchctl or launchctl_print
    now = now or datetime.now(UTC)
    real_home = real_home or Path.home().resolve()
    agent = shell(agent_path(home))
    reload_agent = (f"reload the agent: {LAUNCHCTL} bootout {GUI}/{AGENT_LABEL}; "
                    f"{LAUNCHCTL} bootstrap {GUI} {agent}")  # fmt: skip
    reinstall = "run `honeyjar tripwire monitor install --apply` and the steps it prints"
    checks = [
        _installed("filter script", layout.script, filter_script(), reinstall, owner),
        _installed("eslogger daemon file", layout.plist(ESLOGGER_LABEL), eslogger_plist(layout),
                   reinstall, owner),
        _installed("filter daemon file", layout.plist(FILTER_LABEL),
                   filter_plist(layout, uid, gid), reinstall, owner),
        _job("eslogger daemon", show(f"system/{ESLOGGER_LABEL}"),
             f"sudo {LAUNCHCTL} bootstrap system {_q(layout.plist(ESLOGGER_LABEL))}",
             str(layout.eslogger_log)),
        _job("filter daemon", show(f"system/{FILTER_LABEL}"),
             f"sudo {LAUNCHCTL} bootstrap system {_q(layout.plist(FILTER_LABEL))}",
             str(layout.filter_log)),
        _job("notification agent", show(f"gui/{uid}/{AGENT_LABEL}"),
             f"{LAUNCHCTL} bootstrap {GUI} {agent}", shell(home / STAGING / "agent.log")),
    ]  # fmt: skip
    program = _agent_program(home, real_home, reload_agent)
    if program is not None:
        checks.append(program)
    heartbeat: dict[str, Any] = {}
    with contextlib.suppress(OSError, ValueError):
        loaded = json.loads((layout.events / esfilter.STATUS).read_text(encoding="utf-8"))
        heartbeat = loaded if isinstance(loaded, dict) else {}
    age = _age(heartbeat.get("updated"), now)
    if age is None:
        checks.append(Check("filter heartbeat", False, "no status from the filter yet",
                            f"see {layout.filter_log}"))  # fmt: skip
    elif age > STALE:
        checks.append(Check("filter heartbeat", False, f"updated {ago(age)}",
                            "the filter daemon is not running"))  # fmt: skip
    elif heartbeat.get("problem"):
        checks.append(Check("filter heartbeat", False, str(heartbeat["problem"]), reinstall))
    else:
        checks.append(Check("filter heartbeat", True,
                            f"{_count(heartbeat.get('lines'))} events read, "
                            f"{_count(heartbeat.get('matched'))} about decoys, updated {ago(age)} "
                            f"(every {int(esfilter.HEARTBEAT)}s, and within "
                            f"{int(esfilter.MATCH_BEAT)}s of a decoy event)"))  # fmt: skip
    checks.append(_full_disk_access(layout, heartbeat, age, now))
    expected = hashlib.sha256(path_list(watched_files(home))).hexdigest()
    count = len(watched_files(home))
    if count == 0:
        checks.append(Check("decoy list", False, "no watched decoys planted",
                            "honeyjar tripwire plant --apply"))  # fmt: skip
    elif heartbeat.get("paths_sha256") == expected:
        checks.append(Check("decoy list", True, f"{count} watched decoy(s), up to date"))
    elif heartbeat:
        checks.append(Check("decoy list", False, "the filter's copy is out of date",
                            "run `honeyjar tripwire monitor install --apply`, then only the "
                            "decoy path list step it prints"))  # fmt: skip
    else:
        checks.append(Check("decoy list", None, "unknown until the filter reports"))
    return checks


def _full_disk_access(
    layout: Layout, heartbeat: dict[str, Any], age: float | None, now: datetime
) -> Check:
    name = f"Full Disk Access for {ESLOGGER}"
    if age is not None and age <= STALE and int(heartbeat.get("lines") or 0) > 0:
        return Check(name, True, "granted: events are arriving")
    errors = _tail(layout.eslogger_log)
    if errors and NOT_ROOT.search(errors):
        return Check(name, None, "eslogger says it is not running as root",
                     f"it must run from {layout.plist(ESLOGGER_LABEL)}")  # fmt: skip
    if errors and NOT_PERMITTED.search(errors):
        return Check(name, False, "missing: Endpoint Security refused eslogger", FDA_STEPS)
    started = _age(heartbeat.get("started"), now)
    if started is not None and started > NO_EVENTS_AFTER and age is not None and age <= STALE:
        detail = f"probably missing: no events from eslogger in {int(started)} s"
        return Check(name, False, detail, FDA_STEPS)
    detail = "unknown" if errors is not None else f"unknown ({layout.eslogger_log} not readable)"
    return Check(name, None, detail)


def open_source(home: Path, layout: Layout) -> EsloggerSource | None:
    """The agent's event source, or None if the root side is not installed. Tests replace it."""
    if not layout.events.is_dir():
        return None
    return EsloggerSource(LogTail(layout.events, home / READER_STATE, home))
