"""GitHub CLI tokens."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_yaml, walk_strings
from honeyjar.heuristics import is_placeholder
from honeyjar.models import Risk


class GhDetector(Detector):
    name: ClassVar[str] = "gh"
    title: ClassVar[str] = "GitHub CLI"
    paths: ClassVar[tuple[str, ...]] = (".config/gh/hosts.yml",)

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        # Tokens sit under each host, or under hosts.<host>.users.<user> in newer gh.
        for key, value in walk_strings(load_yaml(src.text)):
            if key == "oauth_token" and not is_placeholder(value):
                src.add(
                    value.strip(),
                    "github oauth token",
                    Risk.CRITICAL,
                    "GitHub CLI token, usually with repo and workflow scopes",
                )
