"""Secrets exported in shell startup files (~/.zshrc, ~/.bashrc and friends)."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import parse_dotenv

REASON = "secret exported to every program started from your shell"
STARTUP_FILES = (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile")


class ShellRcDetector(Detector):
    name: ClassVar[str] = "shellrc"
    title: ClassVar[str] = "shell startup files"
    paths: ClassVar[tuple[str, ...]] = STARTUP_FILES

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        for line, key, value in parse_dotenv(src.text):
            # `$(command)`, backticks and `$VAR` fetch the value at run time.
            if "$" in value or "`" in value:
                continue
            src.add_value(key, value, REASON, line=line)
