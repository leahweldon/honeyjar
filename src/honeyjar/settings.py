"""Package-manager safety settings, edited without disturbing formatting.

Each tool's edit is a pure function from the current file text to the new
text plus a list of changes. Values that are already safe (or stricter) are
left alone, so a second run changes nothing. Option names and file locations
are documented, with sources, in docs/hardening.md.
"""

from __future__ import annotations

import io
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tomlkit
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap
from tomlkit.items import Table

from honeyjar.versions import Version

COOLDOWN_DAYS = 7
CREATED_HEADER = "# Created by honeyjar harden; `honeyjar undo` deletes this file.\n"

#: ``edit(text, skip)``: new text and the changes made, leaving out settings in ``skip``.
Edit = Callable[[str, frozenset[str]], tuple[str, list[str]]]
NOTHING: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class ToolSettings:
    tool: str
    #: Per-user config files, relative to home; the first existing one is edited.
    paths: tuple[str, ...]
    edit: Edit
    reason: str
    #: What the change costs, shown next to the action in the plan.
    trade_off: str = ""
    #: How to opt a project or package back in, shown next to the action.
    opt_in: str = ""
    #: Commands that show the tool is installed (looked up on PATH).
    commands: tuple[str, ...] = ()
    #: Minimum version per setting; older installs skip that setting.
    minimums: Mapping[str, Version] = field(default_factory=dict)
    #: Minimum version for honeyjar's config file to be read at all.
    tool_minimum: Version | None = None
    #: False for tools honeyjar must never run (Yarn: a Corepack shim may download it).
    check_version: bool = True
    #: Planned but never applied unless selected explicitly with --only.
    opt_in_only: bool = False
    #: Each setting honeyjar manages, and how to say it is already in place.
    satisfied: Mapping[str, str] = field(default_factory=dict)

    def create_path(self, home: Path, platform: str) -> str:
        """Where to create the per-user config when the tool has none."""
        if self.tool == "pnpm":
            return self.paths[0] if platform == "darwin" else self.paths[1]
        if self.tool == "pip" and platform == "darwin":
            # pip uses ~/Library/Application Support/pip only if that folder exists.
            return (
                self.paths[1]
                if (home / "Library/Application Support/pip").is_dir()
                else self.paths[0]
            )
        return self.paths[0]

    @property
    def note(self) -> str:
        return f"Trade-off: {self.trade_off}. Opt back in: {self.opt_in}."


# --- INI (line based) --------------------------------------------------------

_HEADER = re.compile(r"^\s*\[\s*([^\]]+?)\s*\]\s*$")


def _key_line(key: str) -> re.Pattern[str]:
    return re.compile(rf"^(\s*{re.escape(key)}\s*[=:]\s*)(.*?)(\s*)$")


def _section_range(lines: list[str], section: str | None) -> tuple[int, int] | None:
    headers = [(i, m.group(1).lower()) for i, ln in enumerate(lines) if (m := _HEADER.match(ln))]
    if section is None:
        return 0, headers[0][0] if headers else len(lines)
    for pos, (index, name) in enumerate(headers):
        if name == section:
            end = headers[pos + 1][0] if pos + 1 < len(headers) else len(lines)
            return index + 1, end
    return None


def ini_value(text: str, key: str, section: str | None = None) -> str | None:
    """The last value of ``key`` in ``section`` (None = before any section header)."""
    lines = text.splitlines()
    bounds = _section_range(lines, section)
    if bounds is None:
        return None
    pattern = _key_line(key)
    value = None
    for line in lines[bounds[0] : bounds[1]]:
        if line.lstrip().startswith(("#", ";")):
            continue
        match = pattern.match(line)
        if match:
            value = match.group(2)
    return value


def ini_set(
    text: str,
    key: str,
    value: str,
    *,
    section: str | None = None,
    sep: str = " = ",
) -> str:
    """Set ``key`` in ``section``, keeping every other line byte for byte."""
    lines = text.splitlines(keepends=True)
    plain = [ln.rstrip("\r\n") for ln in lines]
    bounds = _section_range(plain, section)
    pattern = _key_line(key)
    if bounds is not None:
        start, end = bounds
        hits = [
            i for i in range(start, end)
            if not plain[i].lstrip().startswith(("#", ";")) and pattern.match(plain[i])
        ]  # fmt: skip
        if hits:
            i = hits[-1]
            match = pattern.match(plain[i])
            assert match is not None  # noqa: S101 - matched above
            ending = lines[i][len(plain[i]) :]
            lines[i] = f"{match.group(1)}{value}{match.group(3)}{ending or chr(10)}"
            return "".join(lines)
        insert = end
        while insert > start and not plain[insert - 1].strip():
            insert -= 1
        if insert > 0 and not lines[insert - 1].endswith("\n"):
            lines[insert - 1] += "\n"
        lines.insert(insert, f"{key}{sep}{value}\n")
        return "".join(lines)
    prefix = "" if not text or text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    return f"{text}{prefix}[{section}]\n{key}{sep}{value}\n"


def _is_true(value: str | None) -> bool:
    return value is not None and value.strip().strip("'\"").lower() == "true"


def _int_at_least(value: str | None, minimum: int) -> bool:
    try:
        return value is not None and int(value.strip().strip("'\"")) >= minimum
    except ValueError:
        return False


def edit_npmrc(text: str, skip: frozenset[str] = NOTHING) -> tuple[str, list[str]]:
    changes = []
    if "ignore-scripts" not in skip and not _is_true(ini_value(text, "ignore-scripts")):
        text = ini_set(text, "ignore-scripts", "true", sep="=")
        changes.append("ignore-scripts=true")
    if "min-release-age" not in skip and not _int_at_least(
        ini_value(text, "min-release-age"), COOLDOWN_DAYS
    ):
        text = ini_set(text, "min-release-age", str(COOLDOWN_DAYS), sep="=")
        changes.append(f"min-release-age={COOLDOWN_DAYS}")
    return text, changes


_PIP_DAYS = re.compile(r"^P(\d+)D$", re.IGNORECASE)


def _pip_cooldown_ok(value: str | None) -> bool:
    if value is None or not value.strip():
        return False
    match = _PIP_DAYS.match(value.strip())
    # An absolute date is the user's own choice; leave it.
    return match is None or int(match.group(1)) >= COOLDOWN_DAYS


def edit_pip_conf(text: str, skip: frozenset[str] = NOTHING) -> tuple[str, list[str]]:
    key = "uploaded-prior-to"
    if key in skip:
        return text, []
    if any(_pip_cooldown_ok(ini_value(text, key, s)) for s in ("global", "install")):
        return text, []
    return ini_set(text, key, f"P{COOLDOWN_DAYS}D", section="global"), [
        f"[global] {key} = P{COOLDOWN_DAYS}D"
    ]


# --- YAML (round trip) -------------------------------------------------------


def _yaml_edit(text: str, apply: Callable[[dict[Any, Any]], list[str]]) -> tuple[str, list[str]]:
    yaml = YAML()
    yaml.preserve_quotes = True
    data: Any = yaml.load(text) if text.strip() else None
    # A file with only comments loads as None; keep those comments in front.
    prefix = ""
    if data is None:
        data = CommentedMap()
        prefix = text if text.endswith("\n") or not text else text + "\n"
    if not isinstance(data, dict):
        raise ValueError("top level is not a mapping")
    changes = apply(data)
    if not changes:
        return text, []
    out = io.StringIO()
    yaml.dump(data, out)
    return prefix + out.getvalue(), changes


def _yarn(data: dict[Any, Any], skip: frozenset[str]) -> list[str]:
    changes = []
    if "enableScripts" not in skip and data.get("enableScripts") is True:
        data["enableScripts"] = False
        changes.append("enableScripts: false")
    if "npmMinimalAgeGate" not in skip and "npmMinimalAgeGate" not in data:
        data["npmMinimalAgeGate"] = "1w"
        changes.append('npmMinimalAgeGate: "1w"')
    return changes


def edit_yarnrc(text: str, skip: frozenset[str] = NOTHING) -> tuple[str, list[str]]:
    return _yaml_edit(text, lambda data: _yarn(data, skip))


PNPM_MINUTES = COOLDOWN_DAYS * 24 * 60


def _pnpm(data: dict[Any, Any], skip: frozenset[str]) -> list[str]:
    changes = []
    current = data.get("minimumReleaseAge")
    too_low = not isinstance(current, int) or isinstance(current, bool) or current < PNPM_MINUTES
    if "minimumReleaseAge" not in skip and too_low:
        data["minimumReleaseAge"] = PNPM_MINUTES
        changes.append(f"minimumReleaseAge: {PNPM_MINUTES}")
    if "dangerouslyAllowAllBuilds" not in skip and data.get("dangerouslyAllowAllBuilds") is True:
        data["dangerouslyAllowAllBuilds"] = False
        changes.append("dangerouslyAllowAllBuilds: false")
    return changes


def edit_pnpm_config(text: str, skip: frozenset[str] = NOTHING) -> tuple[str, list[str]]:
    return _yaml_edit(text, lambda data: _pnpm(data, skip))


# --- TOML (tomlkit) ----------------------------------------------------------

BUN_SECONDS = COOLDOWN_DAYS * 24 * 60 * 60


def edit_bunfig(text: str, skip: frozenset[str] = NOTHING) -> tuple[str, list[str]]:
    if "minimumReleaseAge" in skip:
        return text, []
    doc = tomlkit.parse(text)
    install = doc.get("install")
    if install is None:
        install = tomlkit.table()
        doc["install"] = install
    if not isinstance(install, Table):
        raise ValueError("[install] is not a table")
    current = install.get("minimumReleaseAge")
    if isinstance(current, int) and not isinstance(current, bool) and current >= BUN_SECONDS:
        return text, []
    install["minimumReleaseAge"] = BUN_SECONDS
    return tomlkit.dumps(doc), [f"[install] minimumReleaseAge = {BUN_SECONDS}"]


def edit_uv_toml(text: str, skip: frozenset[str] = NOTHING) -> tuple[str, list[str]]:
    if "exclude-newer" in skip:
        return text, []
    doc = tomlkit.parse(text)
    if "exclude-newer" in doc:
        return text, []
    doc["exclude-newer"] = "1 week"
    return tomlkit.dumps(doc), ['exclude-newer = "1 week"']


TOOLS: Sequence[ToolSettings] = (
    ToolSettings(
        "npm", (".npmrc",), edit_npmrc,
        "block install scripts and versions newer than 7 days (min-release-age needs npm 11.10+)",
        trade_off="packages with a build step (native modules, node-gyp) will not build, and new "
        "releases, including urgent fixes, arrive 7 days late",
        opt_in="one install: `npm install --ignore-scripts=false`; one package: "
        "`npm rebuild <pkg> --ignore-scripts=false`; one project: `ignore-scripts=false` in its "
        ".npmrc; skip the cooldown for some packages (npm 12+): "
        "`min-release-age-exclude[]=<pkg or glob>`",
        commands=("npm",),
        minimums={"min-release-age": (11, 10, 0)},
        satisfied={
            "ignore-scripts": "ignore-scripts already enabled",
            "min-release-age": "min-release-age already 7 days or more",
        },
    ),
    ToolSettings(
        "pnpm",
        ("Library/Preferences/pnpm/config.yaml", ".config/pnpm/config.yaml"),
        edit_pnpm_config,
        "hold back versions newer than 7 days and keep dependency builds opt-in",
        trade_off="dependencies with build scripts fail the install until approved, and new "
        "releases arrive 7 days late",
        opt_in="`pnpm approve-builds <pkg>`, or `allowBuilds: {<pkg>: true}` in "
        "pnpm-workspace.yaml (pnpm 11; pnpm 10 used `onlyBuiltDependencies`); skip the cooldown: "
        "`minimumReleaseAgeExclude: [<pkg>]`",
        commands=("pnpm",),
        tool_minimum=(11, 0, 0),
        satisfied={
            "minimumReleaseAge": "minimumReleaseAge already 7 days or more",
            "dangerouslyAllowAllBuilds": "dangerouslyAllowAllBuilds already off",
        },
    ),
    ToolSettings(
        "yarn", (".yarnrc.yml",), edit_yarnrc,
        "keep dependency scripts off and hold back versions newer than 1 week "
        "(npmMinimalAgeGate needs Yarn 4.10+; older Yarn rejects unknown settings)",
        trade_off="dependencies with postinstall scripts are not built, and new releases arrive "
        "a week late",
        opt_in='`"dependenciesMeta": {"<pkg>": {"built": true}}` in the root package.json; '
        "exempt from the age gate: `npmPreapprovedPackages: [<pkg or glob>]` in the project's "
        ".yarnrc.yml",
        commands=("yarn",),
        check_version=False,
        satisfied={
            "enableScripts": "enableScripts already off",
            "npmMinimalAgeGate": "npmMinimalAgeGate already set",
        },
    ),
    ToolSettings(
        "bun", (".bunfig.toml",), edit_bunfig,
        "hold back versions newer than 7 days (dependency scripts are already opt-in)",
        trade_off="new releases, including urgent fixes, arrive 7 days late",
        opt_in='builds: `bun pm trust <pkg>` or `"trustedDependencies": [...]` in package.json '
        "(it replaces Bun's built-in list); cooldown: `minimumReleaseAgeExcludes = [\"<pkg>\"]` "
        "under [install], or `bun install --minimum-release-age-excludes <pkg>` for one install",
        commands=("bun",),
        minimums={"minimumReleaseAge": (1, 3, 0)},
        satisfied={"minimumReleaseAge": "minimumReleaseAge already 7 days or more"},
    ),
    ToolSettings(
        "pip",
        (".config/pip/pip.conf", "Library/Application Support/pip/pip.conf", ".pip/pip.conf"),
        edit_pip_conf,
        "hold back uploads newer than 7 days (relative values need pip 26.1+)",
        trade_off="new releases, including urgent fixes, are invisible for 7 days; pip has no "
        "per-package exemption",
        opt_in="one command: `pip install --uploaded-prior-to <ISO date> <pkg>` (the command "
        "line overrides pip.conf), or `pip install --isolated ...`, which ignores all user "
        "configuration including index settings",
        commands=("pip3", "pip"),
        minimums={"uploaded-prior-to": (26, 1, 0)},
        satisfied={"uploaded-prior-to": "uploaded-prior-to already set"},
    ),
    ToolSettings(
        "uv", (".config/uv/uv.toml",), edit_uv_toml,
        "hold back uploads newer than 1 week in EVERY uv project on this machine "
        "(relative values need uv 0.9.17+); opt-in only",
        trade_off="a user-level cutoff applies to every uv project: a project whose uv.lock "
        "includes packages newer than the cutoff can fail to resolve (uv reports a global "
        "exclude-newer cutoff). Prefer a per-project cooldown (see advice)",
        opt_in="exempt one project: `exclude-newer = false` in its [tool.uv]; one command: "
        "`--exclude-newer false`; exempt packages: `exclude-newer-package = { <pkg> = false }`",
        commands=("uv",),
        minimums={"exclude-newer": (0, 9, 17)},
        opt_in_only=True,
        satisfied={"exclude-newer": "exclude-newer already set"},
    ),
)  # fmt: skip
