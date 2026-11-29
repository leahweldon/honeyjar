"""Secrets in .env files found under the configured project roots."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import parse_dotenv
from honeyjar.discovery import find_dotenv_files
from honeyjar.models import Issue

REASON = "plaintext secret in a .env file"


class DotenvDetector(Detector):
    name: ClassVar[str] = "dotenv"
    title: ClassVar[str] = ".env files"

    @override
    def candidates(self, ctx: ScanContext, issues: list[Issue]) -> Iterable[Path]:
        result = find_dotenv_files(ctx.roots, ctx.limits)
        if result.stopped:
            issues.append(
                Issue(
                    self.name,
                    None,
                    f".env search stopped early ({result.stopped}); some files may be missed",
                )
            )
        return result.paths

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        for line, key, value in parse_dotenv(src.text):
            src.add_value(key, value, REASON, line=line)
