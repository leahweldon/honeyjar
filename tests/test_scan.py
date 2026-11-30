"""End-to-end scan tests against the fake home fixture."""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path
from typing import ClassVar, override

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar.cli import app
from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.models import Risk, ScanResult
from honeyjar.output import summary_line
from honeyjar.scanner import run_scan
from tests.conftest import PlantedIdentifier, PlantedSecret
from tests.helpers import column_cells, fp, write_files

runner = CliRunner()


def _scan(home: Path) -> ScanResult:
    return run_scan(ScanContext.create(home))


def _cli(*args: str) -> Result:
    return runner.invoke(app, ["scan", *args], env={"COLUMNS": "200"})


def _plain(result: Result) -> str:
    return Text.from_ansi(result.output).plain


def test_every_planted_secret_found_exactly_once(
    fake_home: Path, planted_secrets: list[PlantedSecret]
) -> None:
    result = _scan(fake_home)
    for secret in planted_secrets:
        matches = [f for f in result.findings if f.fingerprint == fp(fake_home, secret.value)]
        assert len(matches) == 1, secret.value
        [finding] = matches
        assert (finding.credential_type, finding.risk.value) == (secret.type, secret.risk), (
            secret.value
        )
        assert finding.path == fake_home / secret.path
        assert finding.line is not None


def test_no_other_findings(
    fake_home: Path,
    planted_secrets: list[PlantedSecret],
    planted_identifiers: list[PlantedIdentifier],
) -> None:
    result = _scan(fake_home)
    assert len(result.findings) == len(planted_secrets)
    flagged = {f.fingerprint for f in result.findings}
    for ident in planted_identifiers:
        assert fp(fake_home, ident.value) not in flagged
    assert result.issues == []


def test_env_example_placeholders_not_flagged(fake_home: Path) -> None:
    result = _scan(fake_home)
    assert not [f for f in result.findings if f.path.name == ".env.example"]


def test_env_reference_is_a_note_not_a_finding(fake_home: Path) -> None:
    result = _scan(fake_home)
    env_local = fake_home / "projects/api/.env.local"
    assert [f.line for f in result.findings if f.path == env_local] == [1]
    [note] = [n for n in result.notes if n.path == env_local]
    assert note.line == 2
    assert "${GITHUB_TOKEN}" in note.message


def test_world_readable_file_raises_risk(fake_home: Path) -> None:
    (fake_home / ".netrc").chmod(0o644)
    [finding] = [f for f in _scan(fake_home).findings if f.path.name == ".netrc"]
    assert finding.risk is Risk.CRITICAL
    assert finding.reason.endswith("file is world-readable")


def _raw_values(secrets: list[PlantedSecret], identifiers: list[PlantedIdentifier]) -> list[str]:
    values = [s.value for s in secrets] + [i.value for i in identifiers]
    for secret in secrets:
        if secret.encoding == "docker-auth":
            values.append(base64.b64encode(f"fake-dev:{secret.value}".encode()).decode())
    return values


@pytest.mark.parametrize("output_format", ["table", "json"])
@pytest.mark.parametrize("min_risk", [r.value for r in Risk])
def test_no_raw_secret_in_any_output(
    fake_home: Path,
    planted_secrets: list[PlantedSecret],
    planted_identifiers: list[PlantedIdentifier],
    output_format: str,
    min_risk: str,
) -> None:
    args = ["--home", str(fake_home), "--min-risk", min_risk]
    if output_format == "json":
        args.append("--json")
    result = _cli(*args)
    output = result.output + _plain(result)
    assert "FAKE-" not in output
    for value in _raw_values(planted_secrets, planted_identifiers):
        assert value not in output
        assert value[5:] not in output


def test_table_output(fake_home: Path) -> None:
    result = _cli("--home", str(fake_home))
    assert result.exit_code == 1
    text = _plain(result)
    assert "33 findings in 26 files: 15 critical, 16 high, 2 medium, 0 low." in text
    assert "npm / Yarn" in text
    assert "~/.npmrc:2" in text
    assert "Good practice:" in text
    assert "~/projects/api/.env.local:2 uses ${GITHUB_TOKEN}" in text


def test_json_output(fake_home: Path, planted_secrets: list[PlantedSecret]) -> None:
    result = _cli("--home", str(fake_home), "--json")
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data["schema_version"] == 2
    assert data["home"] == str(fake_home)  # outside the real home, so shown as is
    assert data["summary"]["findings"] == len(planted_secrets)
    assert data["summary"]["by_risk"] == {"low": 0, "medium": 2, "high": 16, "critical": 15}
    assert data["summary"]["has_critical"] is True
    first = data["findings"][0]
    assert set(first) == {
        "source", "credential_type", "path", "line",
        "risk", "reason", "preview", "fingerprint",
    }  # fmt: skip
    assert first["path"] == "~/.npmrc"
    assert first["fingerprint"].startswith("hmac-sha256:")
    assert data["notes"][0]["line"] == 2


@pytest.mark.parametrize(("min_risk", "shown"), [("low", 33), ("high", 31), ("critical", 15)])
def test_min_risk_filters(fake_home: Path, min_risk: str, shown: int) -> None:
    result = _cli("--home", str(fake_home), "--json", "--min-risk", min_risk)
    data = json.loads(result.stdout)
    assert len(data["findings"]) == data["summary"]["shown"] == shown
    assert {f["risk"] for f in data["findings"]} <= {
        r.value for r in Risk if r.rank >= Risk(min_risk).rank
    }
    assert result.exit_code == 1


def test_min_risk_is_case_insensitive_and_validated(fake_home: Path) -> None:
    assert _cli("--home", str(fake_home), "--json", "--min-risk", "CRITICAL").exit_code == 1
    assert _cli("--home", str(fake_home), "--min-risk", "severe").exit_code == 2


def test_table_reports_hidden_count(fake_home: Path) -> None:
    text = _plain(_cli("--home", str(fake_home), "--min-risk", "critical"))
    assert "18 below critical not shown." in text


def test_clean_home_exits_zero() -> None:
    result = _cli()
    assert result.exit_code == 0, result.output
    assert "Scanned ~\n" in _plain(result)
    assert "No plaintext credentials found in 0 files." in _plain(result)


def test_high_findings_alone_exit_zero(tmp_path: Path) -> None:
    home = write_files(tmp_path / "home", {".netrc": "machine x password FAKE-scan-0001\n"})
    assert _cli("--home", str(home)).exit_code == 0


def test_roots_and_max_depth(tmp_path: Path) -> None:
    home = write_files(tmp_path / "home", {"a/.env": "API_KEY=FAKE-scan-0002\n"})
    work = write_files(
        tmp_path / "work",
        {".env": "API_KEY=FAKE-scan-0003\n", "deep/er/.env": "API_KEY=FAKE-scan-0004\n"},
    )
    data = json.loads(
        _cli("--home", str(home), "--root", str(work), "--max-depth", "0", "--json").stdout
    )
    assert [f["path"] for f in data["findings"]] == [str(work / ".env")]


def test_warnings_are_rendered(tmp_path: Path) -> None:
    home = write_files(tmp_path / "home", {".kube/config": "users: [unclosed FAKE-scan-0005\n"})
    text = _plain(_cli("--home", str(home)))
    assert "Warnings:" in text
    assert "~/.kube/config: could not parse file (" in text
    assert "FAKE-" not in text


class _Duplicate(Detector):
    name: ClassVar[str] = "dup"
    title: ClassVar[str] = "Dup"
    paths: ClassVar[tuple[str, ...]] = ("creds",)

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        src.add("FAKE-dup-0001", "generic secret", Risk.MEDIUM, "r", line=1)


def test_scanner_deduplicates(tmp_path: Path) -> None:
    home = write_files(tmp_path, {"creds": "x\n"})
    result = run_scan(ScanContext.create(home), [_Duplicate(), _Duplicate()])
    assert len(result.findings) == 1
    assert result.files_scanned == 2


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({}, "No plaintext credentials found in 0 files."),
        (
            {".netrc": "machine x password FAKE-scan-0006\n"},
            "1 finding in 1 file: 0 critical, 1 high, 0 medium, 0 low.",
        ),
    ],
)
def test_summary_line(tmp_path: Path, files: dict[str, str | bytes], expected: str) -> None:
    home = write_files(tmp_path / "home", files)
    assert summary_line(_scan(home), Risk.LOW) == expected


def test_output_never_reveals_the_real_home(sandbox_home: Path, fake_home: Path) -> None:
    """A home inside the user's own home is shown with ~, never as an absolute path."""
    home = sandbox_home / "projects/fake_home"
    shutil.copytree(fake_home, home)
    work = write_files(sandbox_home / "work", {".env": "API_KEY=FAKE-scan-0007\n"})
    real = str(sandbox_home.resolve())
    for extra in ([], ["--json"]):
        result = _cli("--home", str(home), "--root", str(home), "--root", str(work), *extra)
        output = _plain(result)
        assert real not in output
        assert sandbox_home.name not in output
    text = _plain(_cli("--home", str(home), "--root", str(home), "--root", str(work)))
    assert "Scanned ~/projects/fake_home (shown as ~)" in text
    assert "~/.npmrc:2" in text
    assert "$HOME/work/.env:1" in text
    data = json.loads(_cli("--home", str(home), "--json").stdout)
    assert data["home"] == "~/projects/fake_home"
    assert data["findings"][0]["path"] == "~/.npmrc"


def test_relative_home_is_shown_as_typed(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(fake_home.parent)
    result = _cli("--home", fake_home.name)
    text = _plain(result)
    assert f"Scanned {fake_home.name} (shown as ~)" in text
    assert str(fake_home) not in text
    assert result.exit_code == 1


def test_scan_table_never_truncates_paths(tmp_path: Path) -> None:
    rel = "projects/a-rather-long-project-name/services/payments-api/config/.env.production"
    home = write_files(tmp_path / "home", {rel: "API_KEY=FAKE-long-path-0001\n"})
    for width in ("100", "70"):
        result = runner.invoke(app, ["scan", "--home", str(home)], env={"COLUMNS": width})
        table = _plain(result).split("\n1 finding in", 1)[0]
        cells = column_cells(table, "Location", "Secret", "Risk")
        assert cells == [f"~/{rel}:1"]
