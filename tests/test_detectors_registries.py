from __future__ import annotations

from pathlib import Path

from honeyjar.detectors.cargo import CargoDetector
from honeyjar.detectors.gem import GemDetector
from honeyjar.detectors.npm import NpmDetector
from honeyjar.detectors.pypi import PypiDetector
from honeyjar.redact import fingerprint
from tests.helpers import run, summary


def test_npmrc_keys(tmp_path: Path) -> None:
    report = run(
        NpmDetector(),
        tmp_path,
        {
            ".npmrc": (
                "; comment\n"
                "registry=https://registry.npmjs.org/\n"
                "//registry.npmjs.org/:_authToken=FAKE-npm-0001\n"
                "//npm.example.com/:_auth='FAKE-npm-0002'\n"
                "//npm.example.com/:_password=FAKE-npm-0003\n"
                "//npm.example.com/:username=bob\n"
                "//other.example.com/:_authToken=${NPM_TOKEN}\n"
                "//other.example.com/:_authToken=\n"
                "garbage line\n"
            )
        },
    )
    assert summary(report) == [
        ("npm auth token", "critical", 3),
        ("npm basic auth", "critical", 4),
        ("npm password", "critical", 5),
    ]
    assert report.findings[1].fingerprint == fingerprint("FAKE-npm-0002")
    [note] = report.notes
    assert (note.line, "${NPM_TOKEN}" in note.message) == (7, True)


def test_yarnrc_v1_and_v2(tmp_path: Path) -> None:
    report = run(
        NpmDetector(),
        tmp_path,
        {
            ".yarnrc": (
                '"//registry.yarnpkg.com/:_authToken" "FAKE-yarn-0001"\n'
                "lastUpdateCheck 1700000000\n"
                "malformed\n"
                '"unbalanced value\n'
            ),
            ".yarnrc.yml": (
                "nodeLinker: node-modules\n"
                "npmScopes:\n"
                "  acme:\n"
                '    npmAuthToken: "FAKE-yarn-0002"\n'
                "npmRegistries:\n"
                '  "https://npm.example.com":\n'
                '    npmAuthToken: "${YARN_TOKEN}"\n'
            ),
        },
    )
    assert summary(report) == [
        ("npm auth token", "critical", 1),
        ("npm auth token", "critical", 4),
    ]
    assert report.notes[0].line == 7


def test_pypirc_main_test_and_password(tmp_path: Path) -> None:
    report = run(
        PypiDetector(),
        tmp_path,
        {
            ".pypirc": (
                "[distutils]\nindex-servers = pypi\n\n"
                "[pypi]\nusername = __token__\npassword = FAKE-pypi-0001\n\n"
                "[internal]\nrepository = https://test.pypi.org/legacy/\n"
                "username = alice\npassword = FAKE-pypi-0002\n\n"
                "[env]\nusername = __token__\npassword = ${PYPI_TOKEN}\n\n"
                "[blank]\nusername = __token__\npassword =\n\n"
                "[nopass]\nusername = x\n"
            )
        },
    )
    assert summary(report) == [
        ("pypi token", "critical", 6),
        ("pypi password", "high", 11),
    ]
    assert len(report.notes) == 1


def test_pip_conf_and_uv_toml(tmp_path: Path) -> None:
    report = run(
        PypiDetector(),
        tmp_path,
        {
            ".config/pip/pip.conf": (
                "[global]\n"
                "index-url = https://pypi.org/simple\n"
                "extra-index-url =\n"
                "    https://u:FAKE-pip-0001@a.example.com/simple\n"
                "    https://u:${PIP_PW}@b.example.com/simple\n"
                "    https://u:password@c.example.com/simple\n"
            ),
            ".config/uv/uv.toml": (
                '[[index]]\nname = "corp"\nurl = "https://u:FAKE-uv-0002@d.example.com/simple"\n'
            ),
        },
    )
    assert summary(report) == [
        ("package index password", "high", 4),
        ("package index password", "high", 3),
    ]
    assert len(report.notes) == 1


def test_cargo_tokens(tmp_path: Path) -> None:
    report = run(
        CargoDetector(),
        tmp_path,
        {
            ".cargo/credentials.toml": (
                '[registry]\ntoken = "FAKE-cargo-0001"\n\n'
                '[registries.corp]\ntoken = "FAKE-cargo-0002"\n\n'
                '[registries.empty]\ntoken = ""\n'
            )
        },
    )
    assert summary(report) == [
        ("cargo registry token", "critical", 2),
        ("cargo registry token", "critical", 5),
    ]


def test_gem_credentials(tmp_path: Path) -> None:
    report = run(
        GemDetector(),
        tmp_path,
        {
            ".gem/credentials": (
                "---\n:rubygems_api_key: FAKE-gem-0001\n"
                "https://gems.example.com: FAKE-gem-0002\n:empty: ''\n:count: 3\n"
            )
        },
    )
    assert summary(report) == [
        ("rubygems api key", "critical", 2),
        ("rubygems api key", "critical", 3),
    ]


def test_invalid_yaml_reports_issue(tmp_path: Path) -> None:
    report = run(GemDetector(), tmp_path, {".gem/credentials": "key: [unclosed FAKE-gem-0003\n"})
    assert report.findings == []
    assert report.issues[0].message.startswith("could not parse file (")
    assert "FAKE" not in report.issues[0].message
