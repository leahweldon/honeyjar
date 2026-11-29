"""Report command, renderers and their privacy guarantees."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar.cli import app
from honeyjar.detectors.base import ScanContext
from honeyjar.diff import compare
from honeyjar.html_report import render_html
from honeyjar.report import build_report, render_markdown
from honeyjar.scanner import run_scan, source_titles
from honeyjar.snapshots import load_all, save, snapshot_dir
from tests.conftest import PlantedIdentifier, PlantedSecret
from tests.helpers import write_files

runner = CliRunner()
T0 = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
T1 = datetime(2026, 11, 29, 13, 0, tzinfo=UTC)
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


def _cli(*args: str) -> Result:
    return runner.invoke(app, list(args), env={"COLUMNS": "200"})


def _plain(text: str) -> str:
    return Text.from_ansi(text).plain


@pytest.fixture
def home_in_real_home(sandbox_home: Path, fake_home: Path) -> Path:
    """The fixture home placed inside the (sandboxed) real home, with two snapshots."""
    home = sandbox_home / "work/fake_home"
    shutil.copytree(fake_home, home)
    ctx = ScanContext.create(home)
    save(run_scan(ctx), now=T0)
    (home / ".npmrc").unlink()
    (home / ".yarnrc.yml").unlink()
    (home / ".netrc").chmod(0o644)
    save(run_scan(ctx), now=T1)
    return home


def _raw_values(secrets: list[PlantedSecret], idents: list[PlantedIdentifier]) -> list[str]:
    values = [s.value for s in secrets] + [i.value for i in idents]
    values += [
        base64.b64encode(f"fake-dev:{s.value}".encode()).decode()
        for s in secrets
        if s.encoding == "docker-auth"
    ]
    return values


def _assert_private(
    text: str,
    sandbox_home: Path,
    secrets: list[PlantedSecret],
    idents: list[PlantedIdentifier],
) -> None:
    for value in _raw_values(secrets, idents):
        assert value not in text
        assert value[5:] not in text
    assert "FAKE-" not in text
    # Previews: at most 4 characters before the ellipsis.
    for match in re.finditer(r"([^\s<>`|]*)…", text):
        assert len(match.group(1)) <= 4, match.group(0)
    assert str(sandbox_home) not in text
    assert str(sandbox_home.resolve()) not in text
    assert sandbox_home.name not in text


# --- renderers ---------------------------------------------------------------


@pytest.mark.parametrize("output", ["html", "markdown"])
def test_reports_never_leak(
    home_in_real_home: Path,
    sandbox_home: Path,
    planted_secrets: list[PlantedSecret],
    planted_identifiers: list[PlantedIdentifier],
    output: str,
    tmp_path: Path,
) -> None:
    if output == "html":
        target = tmp_path / "r.html"
        result = _cli("report", "--home", str(home_in_real_home), "--html", str(target))
        text = target.read_text()
    else:
        result = _cli("report", "--home", str(home_in_real_home), "--format", "markdown")
        text = result.stdout
    assert result.exit_code == 0, result.output
    _assert_private(text, sandbox_home, planted_secrets, planted_identifiers)
    _assert_private(result.output, sandbox_home, planted_secrets, planted_identifiers)
    assert "~/.pypirc:8" in text
    assert "FAKE…" in text


def test_html_is_self_contained(home_in_real_home: Path, tmp_path: Path) -> None:
    target = tmp_path / "report.html"
    _cli("report", "--home", str(home_in_real_home), "--html", str(target))
    html = target.read_text()
    lowered = html.lower()
    assert "<script" not in lowered
    assert not re.search(r"https?:|//[a-z]|www\.", lowered)
    for banned in ("src=", "href=", "url(", "@import", "<link", "<img", "<iframe", " style=",
                   "<form", "<object", "<embed"):  # fmt: skip
        assert banned not in lowered, banned
    csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', html)
    assert csp is not None
    policy = csp.group(1)
    assert "default-src &#x27;none&#x27;" in policy
    assert "unsafe" not in policy
    [style] = re.findall(r"<style>(.*?)</style>", html, re.DOTALL)
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"style-src &#x27;sha256-{digest}&#x27;" in policy
    assert "prefers-color-scheme: dark" in style


def test_html_contents(home_in_real_home: Path, tmp_path: Path) -> None:
    target = tmp_path / "report.html"
    _cli("report", "--home", str(home_in_real_home), "--html", str(target))
    html = target.read_text()
    assert '<span class="score">13</span>' in html
    assert 'Grade <span class="grade">F</span>' in html
    assert "Before and after" in html
    assert "20261129T120000Z" in html
    assert "20261129T130000Z" in html
    assert "high → critical" in html
    assert "By source" in html
    assert "How to fix" in html
    assert "gh auth login" in html
    assert "~/work/fake_home (shown as ~)" in html
    assert ".ring { --pct: 13;" in html


def test_html_labels_use_sentence_case(home_in_real_home: Path, tmp_path: Path) -> None:
    target = tmp_path / "report.html"
    _cli("report", "--home", str(home_in_real_home), "--html", str(target))
    html = target.read_text()
    assert "text-transform" not in html
    for text in ("Critical", "High", "Medium", "Low", "Fixed", "New", "Risk changed",
                 "Unchanged", "Worst risk", "Score penalty"):  # fmt: skip
        assert f">{text}<" in html, text
    assert ">Risk Changed<" not in html
    for heading in ("Before and after", "By source", "How to fix", "Good practice"):
        assert f"<h2>{heading}</h2>" in html


@posix_only
def test_html_written_owner_only_and_warns(home_in_real_home: Path, tmp_path: Path) -> None:
    target = tmp_path / "report.html"
    target.write_text("old")
    target.chmod(0o644)
    result = _cli("report", "--home", str(home_in_real_home), "--html", str(target))
    assert target.stat().st_mode & 0o777 == 0o600
    assert "owner-only permissions" in result.stderr
    assert "file locations" in result.stderr
    assert "file locations" not in result.stdout


@posix_only
def test_html_refuses_symlink_target(home_in_real_home: Path, tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    (tmp_path / "r.html").symlink_to(victim)
    result = _cli("report", "--home", str(home_in_real_home), "--html", str(tmp_path / "r.html"))
    assert result.exit_code == 2
    assert victim.read_text() == "keep"


def test_markdown_structure(home_in_real_home: Path) -> None:
    md = _cli("report", "--home", str(home_in_real_home), "--format", "markdown").stdout
    assert md.startswith("# honeyjar report\n")
    assert "**Score: 13/100 (grade F)**" in md
    assert "## Changes since 20261129T120000Z" in md
    assert "Score 12 → 13 (+1). 2 fixed, 0 new, 1 risk changed, 30 unchanged." in md
    assert "- npm auth token (critical) at `~/.npmrc`" in md
    assert "| critical | PyPI / pip | pypi token | `~/.pypirc:8` |" in md
    assert "## How to fix" in md
    assert "## Good practice" in md


def test_terminal_report(home_in_real_home: Path) -> None:
    result = _cli("report", "--home", str(home_in_real_home))
    text = _plain(result.stdout)
    assert result.exit_code == 0
    assert "Report for ~/work/fake_home (shown as ~)" in text
    assert "Score 13/100  Grade F" in text
    assert "Fixed: npm auth token at ~/.npmrc (critical)" in text
    assert "Risk changed: netrc password at ~/.netrc (high → critical)" in text


def test_fixture_score_matches_docs(fake_home: Path) -> None:
    report = build_report(run_scan(ScanContext.create(fake_home)), source_titles())
    assert (report.score.value, report.score.grade, report.score.penalty) == (12, "F", 426.25)


def test_empty_home_reports(tmp_path: Path) -> None:
    home = write_files(tmp_path / "home", {})
    report = build_report(run_scan(ScanContext.create(home)), source_titles(), now=T0)
    assert "No plaintext credentials found." in render_markdown(report)
    html = render_html(report)
    assert "No plaintext credentials found." in html
    assert '<span class="score">100</span>' in html
    assert ".seg.r-critical { display: none; }" in html


def test_markdown_escapes_table_cells(tmp_path: Path) -> None:
    home = write_files(tmp_path / "home", {"a|b/.env": "API_KEY=FAKE-md-0001\n"})
    md = render_markdown(build_report(run_scan(ScanContext.create(home)), source_titles()))
    assert "`~/a\\|b/.env:1`" in md


def test_html_escapes_paths(tmp_path: Path) -> None:
    home = write_files(tmp_path / "home", {"<b>x</b>/.env": "API_KEY=FAKE-html-0001\n"})
    html = render_html(build_report(run_scan(ScanContext.create(home)), source_titles()))
    assert "<b>x</b>" not in html
    assert "&lt;b&gt;x&lt;/b&gt;" in html


def test_diff_with_score_drop_and_no_change(fake_home: Path) -> None:
    ctx = ScanContext.create(fake_home)
    a, _ = save(run_scan(ctx), now=T0)
    (fake_home / ".npmrc").chmod(0o644)
    b, _ = save(run_scan(ctx), now=T1)
    worse = render_html(build_report(run_scan(ctx), source_titles(), diff=compare(a, b)))
    same = render_html(build_report(run_scan(ctx), source_titles(), diff=compare(b, b)))
    assert '<span class="delta-down">' in worse or "±0" in worse
    assert "±0" in same
    assert "Score 12 → 12 (±0)." in render_markdown(
        build_report(run_scan(ctx), source_titles(), diff=compare(b, b))
    )


# --- snapshots via the CLI ---------------------------------------------------


@posix_only
def test_scan_save(fake_home: Path) -> None:
    result = _cli("scan", "--home", str(fake_home), "--save", "--json")
    assert result.exit_code == 1
    json.loads(result.stdout)  # stdout stays pure JSON
    assert "Saved snapshot" in result.stderr
    [snap], _ = load_all(fake_home)
    assert f"~/.honeyjar/snapshots/{snap.id}.json" in result.stderr
    assert (snapshot_dir(fake_home) / f"{snap.id}.json").stat().st_mode & 0o777 == 0o600


def test_scan_save_refuses_symlinked_dir(fake_home: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (fake_home / ".honeyjar").symlink_to(elsewhere)
    result = _cli("scan", "--home", str(fake_home), "--save")
    assert result.exit_code == 2
    assert "fingerprint key: cannot use .honeyjar" in result.stderr
    assert "symlink" in result.stderr
    assert list(elsewhere.iterdir()) == []


def test_scan_save_failure_exits_2(fake_home: Path) -> None:
    (fake_home / ".honeyjar").mkdir()
    (fake_home / ".honeyjar/snapshots").write_text("not a directory")
    result = _cli("scan", "--home", str(fake_home), "--save")
    assert result.exit_code == 2
    assert "could not save snapshot" in result.stderr


def test_report_list(home_in_real_home: Path) -> None:
    (snapshot_dir(home_in_real_home) / "junk.json").write_text("nope")
    result = _cli("report", "--home", str(home_in_real_home), "--list")
    text = _plain(result.stdout)
    assert "Snapshots in ~/.honeyjar/snapshots" in text
    assert "20261129T120000Z" in text
    assert "20261129T130000Z" in text
    assert "junk.json: skipped" in result.stderr


def test_report_list_empty(tmp_path: Path) -> None:
    result = _cli("report", "--home", str(tmp_path), "--list")
    assert "No snapshots in ~/.honeyjar/snapshots" in _plain(result.stdout)


def test_compare_with_ids_and_prefixes(home_in_real_home: Path) -> None:
    result = _cli(
        "report", "--home", str(home_in_real_home), "--compare", "20261129T13", "20261129T12",
        "--format", "markdown",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "## Changes since 20261129T130000Z" in result.stdout
    assert "Score 13 → 12 (-1). 0 fixed, 2 new, 1 risk changed" in result.stdout


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--compare", "only-one"], "exactly two"),
        (["20261129T12", "20261129T13"], "only used with --compare"),
        (["--compare", "1999", "20261129T13"], "no snapshot matches"),
        (["--compare", "20261129", "20261129T13"], "matches 2 snapshots"),
    ],
)
def test_compare_errors(home_in_real_home: Path, args: list[str], message: str) -> None:
    result = _cli("report", "--home", str(home_in_real_home), *args)
    assert result.exit_code == 2
    assert message in result.stderr


def test_compare_needs_two_snapshots(fake_home: Path) -> None:
    result = _cli("report", "--home", str(fake_home), "--compare")
    assert result.exit_code == 2
    assert "needs two snapshots" in result.stderr


def test_report_without_snapshots_has_no_diff(fake_home: Path) -> None:
    md = _cli("report", "--home", str(fake_home), "--format", "markdown").stdout
    assert "## Changes" not in md
    assert "**Score: 12/100 (grade F)**" in md


def test_unreadable_snapshot_becomes_warning(home_in_real_home: Path) -> None:
    (snapshot_dir(home_in_real_home) / "bad.json").write_text("{")
    md = _cli("report", "--home", str(home_in_real_home), "--format", "markdown").stdout
    assert "snapshot bad.json: skipped (JSONDecodeError)" in md
