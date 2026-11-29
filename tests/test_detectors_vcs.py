from __future__ import annotations

from pathlib import Path

from honeyjar.detectors.gh import GhDetector
from honeyjar.detectors.git import GitDetector
from tests.helpers import run, summary


def test_gh_hosts_old_and_new_layout(tmp_path: Path) -> None:
    report = run(
        GhDetector(),
        tmp_path,
        {
            ".config/gh/hosts.yml": (
                "github.com:\n"
                "    user: alice\n"
                "    oauth_token: FAKE-gh-0001\n"
                "    users:\n"
                "        alice:\n"
                "            oauth_token: FAKE-gh-0002\n"
                "ghe.example.com:\n"
                "    user: bob\n"
                "    git_protocol: ssh\n"
            )
        },
    )
    assert summary(report) == [
        ("github oauth token", "critical", 3),
        ("github oauth token", "critical", 6),
    ]


def test_gh_keyring_only_has_no_findings(tmp_path: Path) -> None:
    report = run(GhDetector(), tmp_path, {".config/gh/hosts.yml": "github.com:\n    user: alice\n"})
    assert report.findings == []


def test_git_credentials(tmp_path: Path) -> None:
    report = run(
        GitDetector(),
        tmp_path,
        {
            ".git-credentials": (
                "https://alice:FAKE-git-0001@github.com\n"
                "https://bob:FAKE-git-0002@git.internal.example.com\n"
                "https://carol:FAKE-git-0003@api.gitlab.com\n"
                "https://dave@github.com\n"
                "https://erin:password@github.com\n"
                "not a url\n"
                "https://x:y@[broken\n"
                "\n"
            )
        },
    )
    assert summary(report) == [
        ("git credential", "critical", 1),
        ("git credential", "high", 2),
        ("git credential", "critical", 3),
    ]
    assert "github.com" in report.findings[0].reason


def test_netrc(tmp_path: Path) -> None:
    report = run(
        GitDetector(),
        tmp_path,
        {
            ".netrc": (
                "machine api.example.com login a password FAKE-netrc-0001\n"
                "machine other.example.com login b password changeme\n"
            )
        },
    )
    assert summary(report) == [("netrc password", "high", 1)]
    assert report.findings[0].reason == "plaintext password for api.example.com"
