from __future__ import annotations

import os
from pathlib import Path
from typing import ClassVar, override

import pytest

from honeyjar.detectors import base
from honeyjar.detectors.base import Detector, ScanContext, SourceFile, permission_problem
from honeyjar.models import Risk

SECRET = "FAKE-base-secret-value-0001"
TEST_KEY = bytes(32)


class LineDetector(Detector):
    """Test detector: every ``key=value`` line goes through add_value."""

    name: ClassVar[str] = "test"
    title: ClassVar[str] = "Test"
    paths: ClassVar[tuple[str, ...]] = ("creds.txt", "glob/*.txt")

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        for number, line in enumerate(src.lines, start=1):
            if line == "boom":
                raise ValueError(f"bad line {line} {SECRET}")
            key, _, value = line.partition("=")
            src.add_value(key, value, "test reason", line=number)


def _write(path: Path, text: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


def _scan(home: Path) -> base.DetectorReport:
    return LineDetector().scan(ScanContext.create(home))


def test_finds_values_and_notes_references(tmp_path: Path) -> None:
    _write(tmp_path / "creds.txt", f"NODE_ENV=dev\nNPM_TOKEN={SECRET}\nGH_TOKEN=${{GH_TOKEN}}\n")
    report = _scan(tmp_path)
    assert report.files == 1
    [finding] = report.findings
    assert (finding.credential_type, finding.risk, finding.line) == ("npm token", Risk.CRITICAL, 2)
    assert finding.path == tmp_path.resolve() / "creds.txt"
    [note] = report.notes
    assert note.line == 3
    assert "${GH_TOKEN}" in note.message


def test_glob_paths(tmp_path: Path) -> None:
    _write(tmp_path / "glob/a.txt", f"API_TOKEN={SECRET}\n")
    _write(tmp_path / "glob/b.txt", "API_TOKEN=FAKE-base-secret-value-0002\n")
    assert len(_scan(tmp_path).findings) == 2


def test_missing_files_are_ignored(tmp_path: Path) -> None:
    report = _scan(tmp_path)
    assert (report.files, report.findings, report.issues) == (0, [], [])


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize(
    ("mode", "risk", "reason"),
    [
        (0o600, Risk.MEDIUM, None),
        (0o640, Risk.HIGH, "file is group-readable"),
        (0o644, Risk.HIGH, "file is world-readable"),
        (0o604, Risk.HIGH, "file is world-readable"),
    ],
)
def test_permissions_raise_risk(tmp_path: Path, mode: int, risk: Risk, reason: str | None) -> None:
    _write(tmp_path / "creds.txt", f"DB_PASSWORD={SECRET}\n", mode)
    [finding] = _scan(tmp_path).findings
    assert finding.risk is risk
    if reason:
        assert finding.reason.endswith(reason)


def test_permission_bump_caps_at_critical(tmp_path: Path) -> None:
    _write(tmp_path / "creds.txt", f"NPM_TOKEN={SECRET}\n", 0o644)
    [finding] = _scan(tmp_path).findings
    assert finding.risk is Risk.CRITICAL


def test_permission_problem_off_posix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "name", "nt")
    assert permission_problem(0o644) is None


def test_symlink_outside_home_is_skipped(tmp_path: Path) -> None:
    home, outside = tmp_path / "home", tmp_path / "outside"
    _write(outside / "real.txt", f"NPM_TOKEN={SECRET}\n")
    home.mkdir()
    (home / "creds.txt").symlink_to(outside / "real.txt")
    report = _scan(home)
    assert report.findings == []
    assert report.files == 0
    [issue] = report.issues
    assert "outside the scanned home" in issue.message


def test_symlink_inside_home_is_followed_once(tmp_path: Path) -> None:
    _write(tmp_path / "glob/real.txt", f"NPM_TOKEN={SECRET}\n")
    (tmp_path / "creds.txt").symlink_to(tmp_path / "glob/real.txt")
    report = _scan(tmp_path)
    assert len(report.findings) == 1
    assert report.files == 1


def test_oversized_file_is_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base, "MAX_FILE_BYTES", 10)
    _write(tmp_path / "creds.txt", f"NPM_TOKEN={SECRET}\n")
    report = _scan(tmp_path)
    assert report.findings == []
    assert "larger than" in report.issues[0].message


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs non-root POSIX")
def test_unreadable_file_is_reported(tmp_path: Path) -> None:
    _write(tmp_path / "creds.txt", f"NPM_TOKEN={SECRET}\n", 0o000)
    report = _scan(tmp_path)
    assert report.issues[0].message == "could not read file (PermissionError)"


def test_parse_error_never_leaks_content(tmp_path: Path) -> None:
    _write(tmp_path / "creds.txt", f"NPM_TOKEN={SECRET}\nboom\n")
    report = _scan(tmp_path)
    [issue] = report.issues
    assert issue.message == "could not parse file (ValueError)"
    assert SECRET not in str(report.issues)
    assert len(report.findings) == 1


def test_line_of_handles_json_escapes() -> None:
    src = SourceFile("t", Path("x"), 'a\n{"k": "a\\"b"}\n')
    assert src.line_of('a"b') == 2
    assert src.line_of("") is None
    assert src.line_of("missing") is None


def test_add_value_without_line_locates_reference() -> None:
    src = SourceFile("t", Path("x"), "first\nTOKEN=${MY_TOKEN}\n")
    assert src.add_value("TOKEN", "${MY_TOKEN}", "r") is False
    assert src.notes[0].line == 2


def test_context_defaults_and_roots(tmp_path: Path) -> None:
    ctx = ScanContext.create(tmp_path)
    assert ctx.roots == (tmp_path.resolve(),)
    other = tmp_path / "other"
    other.mkdir()
    ctx = ScanContext.create(tmp_path / "home", roots=[other, other], key=TEST_KEY)
    assert ctx.roots == (other.resolve(),)
    assert ctx.allowed(other / "x")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("~/.ssh/id_ed25519", ".ssh/id_ed25519"),
        ("~", ""),
        ("relative/key", None),
        ("~/../escape", None),
    ],
)
def test_expand_user_stays_in_scanned_home(tmp_path: Path, raw: str, expected: str | None) -> None:
    ctx = ScanContext.create(tmp_path)
    result = ctx.expand_user(raw)
    if expected is None:
        assert result is None
    else:
        assert result == ctx.home / expected


def test_expand_user_absolute(tmp_path: Path) -> None:
    ctx = ScanContext.create(tmp_path / "home", key=TEST_KEY)
    assert ctx.expand_user(str(ctx.home / "k")) == ctx.home / "k"
    assert ctx.expand_user("/etc/ssh/key") is None
