"""Guards on the fake home fixture itself."""

from __future__ import annotations

import base64
import re
from pathlib import Path

import pytest

from tests.conftest import FAKE_HOME_SRC, PlantedIdentifier, PlantedSecret

FAKE_VALUE = re.compile(r"FAKE-[A-Za-z0-9-]+")
RISKS = {"critical", "high", "medium", "low"}

# Shapes of real provider tokens. Fixture values must never match these, so
# secret scanners and push protection never mistake them for live credentials.
REAL_TOKEN_PATTERNS = [
    re.compile(p)
    for p in (
        r"gh[pousr]_[A-Za-z0-9]{36}",
        r"github_pat_[A-Za-z0-9_]{22,}",
        r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        r"sk_(?:live|test)_[0-9A-Za-z]{24,}",
        r"xox[abposr]-[0-9A-Za-z-]{10,}",
        r"npm_[A-Za-z0-9]{36}",
        r"pypi-AgE[A-Za-z0-9_-]{50,}",
        r"sk-ant-[A-Za-z0-9_-]{20,}",
        r"sk-[A-Za-z0-9]{20,}",
        r"AIza[0-9A-Za-z_-]{35}",
        r"glpat-[A-Za-z0-9_-]{20}",
    )
]


def _fixture_files() -> list[Path]:
    return sorted(
        p
        for p in FAKE_HOME_SRC.rglob("*")
        if p.is_file() and ".honeyjar" not in p.relative_to(FAKE_HOME_SRC).parts
    )


def test_every_planted_secret_is_fake_and_present(planted_secrets: list[PlantedSecret]) -> None:
    assert planted_secrets
    for secret in planted_secrets:
        assert secret.value.startswith("FAKE-")
        assert secret.risk in RISKS
        assert secret.type
        text = (FAKE_HOME_SRC / secret.path).read_text(encoding="utf-8")
        if secret.encoding == "docker-auth":
            encoded = base64.b64encode(f"fake-dev:{secret.value}".encode()).decode()
            assert encoded in text
        else:
            assert secret.encoding is None
            assert secret.value in text


def test_manifest_lists_every_fake_value(
    planted_secrets: list[PlantedSecret], planted_identifiers: list[PlantedIdentifier]
) -> None:
    listed = {(s.path, s.value) for s in planted_secrets if s.encoding is None}
    listed |= {(i.path, i.value) for i in planted_identifiers}
    found = {
        (p.relative_to(FAKE_HOME_SRC).as_posix(), v)
        for p in _fixture_files()
        for v in FAKE_VALUE.findall(p.read_text(encoding="utf-8"))
    }
    assert found == listed


def test_identifiers_are_present(planted_identifiers: list[PlantedIdentifier]) -> None:
    for ident in planted_identifiers:
        assert ident.value in (FAKE_HOME_SRC / ident.path).read_text(encoding="utf-8")


def test_planted_values_are_unique(
    planted_secrets: list[PlantedSecret], planted_identifiers: list[PlantedIdentifier]
) -> None:
    values = [s.value for s in planted_secrets] + [i.value for i in planted_identifiers]
    assert len(values) == len(set(values))


@pytest.mark.parametrize(
    "path", _fixture_files(), ids=lambda p: p.relative_to(FAKE_HOME_SRC).as_posix()
)
def test_fixture_contains_no_real_token_shapes(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for pattern in REAL_TOKEN_PATTERNS:
        assert not pattern.search(text), f"{pattern.pattern} matched in {path.name}"


def test_fake_home_is_an_isolated_copy(fake_home: Path) -> None:
    assert fake_home != FAKE_HOME_SRC
    assert (fake_home / ".npmrc").read_text() == (FAKE_HOME_SRC / ".npmrc").read_text()
    for path in fake_home.rglob("*"):
        assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)
    (fake_home / ".npmrc").write_text("changed")
    assert "FAKE-npm-token" in (FAKE_HOME_SRC / ".npmrc").read_text()


def test_sandbox_replaces_real_home(sandbox_home: Path) -> None:
    assert Path.home() == sandbox_home
    assert list(sandbox_home.iterdir()) == []
