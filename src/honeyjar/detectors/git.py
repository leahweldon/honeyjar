"""git credential-store files and netrc passwords."""

from __future__ import annotations

from typing import ClassVar, override
from urllib.parse import urlsplit

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import parse_netrc
from honeyjar.heuristics import is_placeholder
from honeyjar.models import Risk

CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")


class GitDetector(Detector):
    name: ClassVar[str] = "git"
    title: ClassVar[str] = "git credentials"
    paths: ClassVar[tuple[str, ...]] = (".git-credentials", ".config/git/credentials", ".netrc")

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        if src.path.name == ".netrc":
            _netrc(src)
        else:
            _credential_store(src)


def _netrc(src: SourceFile) -> None:
    for machine, password, number in parse_netrc(src.text):
        if not is_placeholder(password):
            reason = f"plaintext password for {machine}"
            src.add(password, "netrc password", Risk.HIGH, reason, line=number)


def _credential_store(src: SourceFile) -> None:
    for number, raw in enumerate(src.lines, start=1):
        try:
            parts = urlsplit(raw.strip())
            password, host = parts.password, parts.hostname or ""
        except ValueError:
            continue
        if not password or is_placeholder(password):
            continue
        if host in CODE_HOSTS or host.endswith(tuple("." + h for h in CODE_HOSTS)):
            reason = f"plaintext credential for {host}, can usually push code"
            src.add(password, "git credential", Risk.CRITICAL, reason, line=number)
        else:
            reason = f"plaintext git credential for {host}"
            src.add(password, "git credential", Risk.HIGH, reason, line=number)
