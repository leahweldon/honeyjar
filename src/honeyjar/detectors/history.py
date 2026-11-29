"""Secrets typed on the command line and kept in shell history."""

from __future__ import annotations

import re
from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.heuristics import env_reference, is_placeholder
from honeyjar.models import Risk

REASON = "typed on the command line and kept in shell history"

_VALUE = r"(\"[^\"]*\"|'[^']*'|[^\s;&|\"']+)"
_ASSIGN = re.compile(r"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_]\w*)=" + _VALUE)
_FISH_SET = re.compile(r"\bset\s+(?:-\w+\s+)+([A-Za-z_]\w*)\s+" + _VALUE)
_FLAG = re.compile(r"--(password|passwd|token|api-key|secret)[= ]" + _VALUE)
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s\"']+")
_BEARER = re.compile(r"[Aa]uthorization:\s*(?:Bearer|bearer|Token|token)\s+([^\s\"']+)")
_DB_PASSWORD = re.compile(r"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b.*?\s-p([^\s\"']+)")
_ZSH_PREFIX = re.compile(r"^: \d+:\d+;")
_FISH_PREFIX = "- cmd: "


class HistoryDetector(Detector):
    name: ClassVar[str] = "history"
    title: ClassVar[str] = "shell history"
    paths: ClassVar[tuple[str, ...]] = (
        ".bash_history",
        ".zsh_history",
        ".zhistory",
        ".sh_history",
        ".local/share/fish/fish_history",
    )

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        for number, raw in enumerate(src.lines, start=1):
            command = _ZSH_PREFIX.sub("", raw).removeprefix(_FISH_PREFIX)
            seen: set[str] = set()
            pairs = [(m.group(1), _unquote(m.group(2))) for m in _ASSIGN.finditer(command)]
            pairs += [(m.group(1), _unquote(m.group(2))) for m in _FISH_SET.finditer(command)]
            pairs += [(m.group(1), _unquote(m.group(2))) for m in _FLAG.finditer(command)]
            pairs += [(None, m.group(0)) for m in _URL.finditer(command)]
            for name, value in pairs:
                if value not in seen and src.add_value(name, value, REASON, line=number):
                    seen.add(value)
            for pattern, kind in ((_BEARER, "bearer token"), (_DB_PASSWORD, "database password")):
                for match in pattern.finditer(command):
                    value = match.group(1)
                    if value in seen or is_placeholder(value) or env_reference(value):
                        continue
                    seen.add(value)
                    src.add(value, kind, Risk.HIGH, REASON, line=number)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value
