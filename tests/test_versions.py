"""Installed tool versions and the settings they allow."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from honeyjar import harden as harden_mod
from honeyjar import keychain
from honeyjar import versions as versions_mod
from honeyjar.backup import Backups
from honeyjar.detectors.base import ScanContext
from honeyjar.harden import Plan, build_plan
from honeyjar.scanner import run_scan
from honeyjar.versions import find_executables, parse_version, show, tool_version
from tests.helpers import fake_tools

pytestmark = pytest.mark.skipif(os.name != "posix", reason="shell-script fake executables")


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("11.10.0\n", (11, 10, 0)),
        ("pip 26.0.1 from /x/site-packages/pip (python 3.12)", (26, 0, 1)),
        ("pip 26.1 from /x (python 3.13)", (26, 1, 0)),
        ("uv 0.9.17 (0123abcd 2025-12-09)", (0, 9, 17)),
        ("1.3.0", (1, 3, 0)),
        ("v10.20.0", (10, 20, 0)),
        ("not a version", None),
        ("", None),
    ],
)
def test_parse_version(output: str, expected: tuple[int, int, int] | None) -> None:
    assert parse_version(output) == expected


def test_show() -> None:
    assert show((26, 1, 0)) == "26.1.0"


def test_tool_version_runs_fake_executables(tmp_path: Path) -> None:
    find = fake_tools(tmp_path, {"pip": "26.0.1", "uv": "0.9.17", "npm": "", "bun": "slow"})
    assert tool_version(find("pip")[0]) == (26, 0, 1)
    assert tool_version(find("uv")[0]) == (0, 9, 17)
    assert tool_version(find("npm")[0]) is None
    assert tool_version(find("bun")[0], timeout=0.2) is None
    assert tool_version(str(tmp_path / "missing")) is None


def test_tool_version_failure_and_environment(tmp_path: Path) -> None:
    failing = tmp_path / "failing"
    failing.write_text("#!/bin/sh\necho 1.2.3\nexit 3\n")
    failing.chmod(0o755)
    assert tool_version(str(failing)) is None
    env_echo = tmp_path / "corepack"
    env_echo.write_text('#!/bin/sh\nread line\necho "1.0.$COREPACK_ENABLE_NETWORK$line"\n')
    env_echo.chmod(0o755)
    # stdin is closed (read gets nothing) and Corepack network access is off.
    assert tool_version(str(env_echo)) == (1, 0, 0)


# --- gating the plan ------------------------------------------------------------


def _plan(home: Path) -> Plan:
    ctx = ScanContext.create(home)
    backups = Backups(home, ctx.key or b"", keychain.MemoryStore())
    return build_plan(run_scan(ctx), ctx, backups.hash, platform="linux")


@pytest.fixture
def home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    return home.resolve()


def _install(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, versions: dict[str, str]) -> Path:
    bin_dir = tmp_path / "bin"
    monkeypatch.setattr(harden_mod, "find_tools", fake_tools(bin_dir, versions))
    return bin_dir


def _changes(plan: Plan) -> dict[str, str]:
    return {a.path.name: a.change for a in plan.actions}


def _advice(plan: Plan) -> dict[str, str]:
    return {item.title: item.text for item in plan.advice}


def test_old_pip_skips_relative_cooldown(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, tmp_path, {"pip3": "26.0.1"})
    plan = _plan(home)
    assert plan.actions == []
    advice = _advice(plan)
    assert advice["Upgrade pip to 26.1.0 to enable uploaded-prior-to"] == (
        "pip 26.0.1 is installed; uploaded-prior-to needs 26.1.0 or later, so honeyjar left "
        "it out. The other settings still apply."
    )


def test_current_pip_gets_the_setting(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, tmp_path, {"pip": "26.1"})
    assert _changes(_plan(home)) == {
        "pip.conf": "creates file with [global] uploaded-prior-to = P7D"
    }


def test_old_npm_keeps_ignore_scripts_only(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, tmp_path, {"npm": "11.9.2"})
    plan = _plan(home)
    assert _changes(plan) == {".npmrc": "creates file with ignore-scripts=true"}
    assert "Upgrade npm to 11.10.0 to enable min-release-age" in _advice(plan)


def test_old_npm_with_existing_config(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (home / ".npmrc").write_text("ignore-scripts=true\n")
    _install(monkeypatch, tmp_path, {"npm": "10.9.0"})
    assert _plan(home).actions == []


@pytest.mark.parametrize(
    ("tool", "version", "advice"),
    [
        ("bun", "1.2.23", "Upgrade bun to 1.3.0 to enable minimumReleaseAge"),
        ("uv", "0.9.16", "Upgrade uv to 0.9.17 to enable exclude-newer"),
        ("pnpm", "10.20.0", "Upgrade pnpm to 11.0.0 to enable its settings"),
    ],
)
def test_old_versions_become_advice(
    home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    version: str,
    advice: str,
) -> None:
    _install(monkeypatch, tmp_path, {tool: version})
    plan = _plan(home)
    assert plan.actions == []
    assert advice in _advice(plan)


def test_unknown_version_skips_gated_settings(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("honeyjar.versions.TIMEOUT_SECONDS", 0.2)
    _install(monkeypatch, tmp_path, {"npm": "", "pnpm": "slow"})
    plan = _plan(home)
    assert _changes(plan) == {".npmrc": "creates file with ignore-scripts=true"}
    advice = _advice(plan)
    assert "did not report a version" in advice["npm version unknown"]
    assert "pnpm version unknown" in advice


def test_yarn_is_never_run(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = _install(monkeypatch, tmp_path, {"yarn": "4.12.0"})
    plan = _plan(home)
    assert not (bin_dir / "yarn-was-run").exists()
    assert _changes(plan) == {".yarnrc.yml": 'creates file with npmMinimalAgeGate: "1w"'}


def test_tools_not_installed_are_not_run(home: Path) -> None:
    assert _plan(home).actions == []


def test_timeout_is_not_extended_by_child_processes(tmp_path: Path) -> None:
    find = fake_tools(tmp_path, {"bun": "slow"})  # the script's `sleep 5` is a child process
    started = time.monotonic()
    assert tool_version(find("bun")[0], timeout=0.3) is None
    assert time.monotonic() - started < 2


# --- noisy output and npm 10 ------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("npm warn cli npm v10.9.4 does not support Node.js v23.1.0\n10.9.4\n", (10, 9, 4)),
        ("Debugger attached.\npip 21.2.4 from /Library/Python/3.9 (python 3.9)\n", (21, 2, 4)),
        ("warning: node 18.20.1 is old\n", (18, 20, 1)),
    ],
)
def test_parse_version_prefers_version_lines(output: str, expected: tuple[int, int, int]) -> None:
    assert parse_version(output) == expected


def _script(path: Path, body: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize(
    "body",
    [
        "echo 10.9.4",
        "echo 'npm warn cli npm v10.9.4 does not support Node.js v23.1.0'\necho 10.9.4",
        "exit 1",  # version unknown: only the cooldown is skipped
    ],
)
def test_npm_10_still_gets_ignore_scripts(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str
) -> None:
    npm = _script(tmp_path / "bin/npm", body)
    monkeypatch.setattr(harden_mod, "find_tools", lambda *c: [npm] if "npm" in c else [])
    plan = _plan(home)
    assert _changes(plan) == {".npmrc": "creates file with ignore-scripts=true"}
    assert [a.key for a in plan.actions] == ["npm-config"]
    advice = _advice(plan)
    assert (
        "Upgrade npm to 11.10.0 to enable min-release-age" in advice
        or "npm version unknown" in advice
    )


# --- several installs ------------------------------------------------------------


def test_find_executables_across_path(tmp_path: Path) -> None:
    a = _script(tmp_path / "a/pip3", "echo 'pip 21.2.4 from x (python 3.9)'")
    b = _script(tmp_path / "b/pip3", "echo 'pip 26.0.1 from y (python 3.12)'")
    (tmp_path / "c").mkdir()
    (tmp_path / "c/pip3").symlink_to(b)  # same install through a symlink
    (tmp_path / "d").mkdir()
    (tmp_path / "d/pip3").write_text("not executable")
    search = os.pathsep.join(str(tmp_path / d) for d in ("a", "b", "c", "d", "missing"))
    assert find_executables(["pip3", "pip"], search_path=search, extra_dirs=()) == [a, b]
    extra = find_executables(["pip3"], search_path="", extra_dirs=[str(tmp_path / "b")])
    assert extra == [b]


def test_apple_shim_needs_developer_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(versions_mod, "developer_dir", lambda: None)
    assert not versions_mod._usable("/usr/bin/pip3")
    assert versions_mod._usable("/opt/homebrew/bin/pip3")
    tools = tmp_path / "CommandLineTools"
    _script(tools / "usr/bin/pip3", "echo 'pip 21.2.4 from x (python 3.9)'")
    monkeypatch.setattr(versions_mod, "developer_dir", lambda: tools)
    assert versions_mod._usable("/usr/bin/pip3")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(versions_mod, "developer_dir", lambda: None)
    assert versions_mod._usable("/usr/bin/pip3")


def test_developer_dir_reads_xcode_select(monkeypatch: pytest.MonkeyPatch) -> None:
    versions_mod.developer_dir.cache_clear()
    monkeypatch.setattr(
        subprocess, "run", lambda *args, **_kw: subprocess.CompletedProcess(args, 2, "", "")
    )
    assert versions_mod.developer_dir() is None
    versions_mod.developer_dir.cache_clear()


def test_pip_settings_follow_the_oldest_install(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    apple = _script(tmp_path / "usr-bin/pip3", "echo 'pip 21.2.4 from /Library/x (python 3.9)'")
    brew = _script(tmp_path / "brew/pip3", "echo 'pip 26.1 from /opt/x (python 3.13)'")
    monkeypatch.setattr(harden_mod, "find_tools", lambda *c: [apple, brew] if "pip3" in c else [])
    plan = _plan(home)
    assert plan.actions == []
    advice = _advice(plan)
    installs = advice["pip installs found"]
    assert f"{apple} 21.2.4" in installs
    assert f"{brew} 26.1.0" in installs
    upgrade = advice["Upgrade pip to 26.1.0 to enable uploaded-prior-to"]
    assert upgrade.startswith(f"pip 21.2.4 ({apple}, the oldest install) is installed")


def test_all_installs_new_enough(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    one = _script(tmp_path / "one/pip3", "echo 'pip 26.1 from x (python 3.12)'")
    two = _script(tmp_path / "two/pip", "echo 'pip 26.2 from y (python 3.13)'")
    monkeypatch.setattr(harden_mod, "find_tools", lambda *c: [one, two] if "pip3" in c else [])
    plan = _plan(home)
    assert [a.key for a in plan.actions] == ["pip-config"]
    assert "pip installs found" in _advice(plan)


def test_one_unknown_install_skips_gated_settings(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = _script(tmp_path / "good/pip3", "echo 'pip 26.1 from x (python 3.12)'")
    broken = _script(tmp_path / "broken/pip3", "exit 1")
    monkeypatch.setattr(harden_mod, "find_tools", lambda *c: [good, broken] if "pip3" in c else [])
    plan = _plan(home)
    assert plan.actions == []
    advice = _advice(plan)
    assert f"{broken} (version unknown)" in advice["pip installs found"]
    assert f"`{broken} --version` did not report a version" in advice["pip version unknown"]
