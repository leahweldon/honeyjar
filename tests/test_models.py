from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from honeyjar.models import Finding, Issue, Note, PathView, Risk, ScanResult, home_label
from honeyjar.redact import fingerprint

HOME = Path("/home/fake")
VIEW = PathView(HOME)
SECRET = "FAKE-model-secret-value-0001"


def _finding(risk: Risk = Risk.HIGH, line: int | None = 3) -> Finding:
    return Finding.create(
        SECRET,
        source="npm",
        credential_type="npm auth token",
        path=HOME / ".npmrc",
        line=line,
        risk=risk,
        reason="registry token can publish packages",
    )


def test_risk_order_and_bump() -> None:
    assert [r.rank for r in (Risk.LOW, Risk.MEDIUM, Risk.HIGH, Risk.CRITICAL)] == [0, 1, 2, 3]
    assert Risk.LOW.bumped() is Risk.MEDIUM
    assert Risk.HIGH.bumped() is Risk.CRITICAL
    assert Risk.CRITICAL.bumped() is Risk.CRITICAL
    assert Risk("high") is Risk.HIGH


def test_finding_keeps_no_raw_value() -> None:
    finding = _finding()
    for value in dataclasses.astuple(finding):
        assert SECRET not in str(value)
    assert SECRET not in repr(finding)
    assert finding.preview == "FAKE…"
    assert finding.fingerprint == fingerprint(SECRET)


def test_finding_location_and_dict() -> None:
    finding = _finding()
    assert finding.location(VIEW) == "~/.npmrc:3"
    assert _finding(line=None).location(VIEW) == "~/.npmrc"
    data = finding.to_dict(VIEW)
    assert data["risk"] == "high"
    assert data["path"] == "~/.npmrc"
    assert SECRET not in str(data)


def test_with_risk_appends_reason() -> None:
    bumped = _finding().with_risk(Risk.CRITICAL, "file is world-readable")
    assert bumped.risk is Risk.CRITICAL
    assert bumped.reason.endswith("; file is world-readable")


REAL = Path("/Users/someone")


@pytest.mark.parametrize(
    ("view", "path", "shown"),
    [
        (PathView(HOME), HOME, "~"),
        (PathView(HOME), HOME / ".npmrc", "~/.npmrc"),
        (PathView(HOME), Path("/srv/app/.env"), "/srv/app/.env"),
        (PathView(REAL / "fake", REAL), REAL / "fake/.npmrc", "~/.npmrc"),
        (PathView(REAL / "fake", REAL), REAL / "work/.env", "$HOME/work/.env"),
        (PathView(REAL / "fake", REAL), REAL, "$HOME"),
        (PathView(REAL, REAL), REAL / ".npmrc", "~/.npmrc"),
    ],
)
def test_path_view(view: PathView, path: Path, shown: str) -> None:
    assert view.show(path) == shown


@pytest.mark.parametrize(
    ("typed", "home", "label"),
    [
        (None, REAL, "~"),
        (REAL, REAL, "~"),
        (REAL / "x/fake", REAL / "x/fake", "~/x/fake"),
        (
            Path("tests/fixtures/fake_home"),
            REAL / "p/tests/fixtures/fake_home",
            "tests/fixtures/fake_home",
        ),
        (Path("/srv/home"), Path("/srv/home"), "/srv/home"),
    ],
)
def test_home_label(typed: Path | None, home: Path, label: str) -> None:
    assert home_label(typed, home, REAL) == label
    assert "someone" not in label


def test_home_label_without_real_home() -> None:
    assert home_label(None, Path("/srv/h"), None) == "/srv/h"


def test_note_and_issue_dicts() -> None:
    note = Note("npm", HOME / ".npmrc", 1, "uses ${NPM_TOKEN}")
    assert note.to_dict(VIEW)["path"] == "~/.npmrc"
    assert note.location(VIEW) == "~/.npmrc:1"
    assert Note("npm", HOME / ".npmrc", None, "m").location(VIEW) == "~/.npmrc"
    issue = Issue("ssh", None, "skipped")
    assert issue.to_dict(VIEW) == {"source": "ssh", "path": None, "message": "skipped"}
    assert Issue("ssh", HOME / "x", "m").to_dict(VIEW)["path"] == "~/x"


@pytest.mark.parametrize(
    ("risks", "critical"),
    [([], False), ([Risk.HIGH], False), ([Risk.LOW, Risk.CRITICAL], True)],
)
def test_scan_result_counts(risks: list[Risk], critical: bool) -> None:
    result = ScanResult(home=HOME, findings=[_finding(r) for r in risks])
    assert result.has_critical is critical
    counts = result.counts()
    assert sum(counts.values()) == len(risks)
    for risk in risks:
        assert counts[risk] >= 1
