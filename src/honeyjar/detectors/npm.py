"""npm and Yarn registry credentials."""

from __future__ import annotations

import shlex
from collections.abc import Iterator
from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_yaml, walk_strings
from honeyjar.heuristics import env_reference, is_placeholder
from honeyjar.models import Risk

REASON = "registry token can publish packages"

# Last segment of an npmrc key (after the registry scope) -> credential type.
_NPMRC_KEYS = {
    "_authToken": "npm auth token",
    "_auth": "npm basic auth",
    "_password": "npm password",
}
_YARN_KEYS = {"npmAuthToken": "npm auth token", "npmAuthIdent": "npm basic auth"}


class NpmDetector(Detector):
    name: ClassVar[str] = "npm"
    title: ClassVar[str] = "npm / Yarn"
    paths: ClassVar[tuple[str, ...]] = (".npmrc", ".yarnrc", ".yarnrc.yml")

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        if src.path.name == ".yarnrc.yml":
            for key, value in walk_strings(load_yaml(src.text)):
                if key in _YARN_KEYS:
                    _record(src, _YARN_KEYS[key], value, None)
            return
        for number, key, value in _pairs(src.lines, yarn_v1=src.path.name == ".yarnrc"):
            kind = _NPMRC_KEYS.get(key.rsplit(":", 1)[-1])
            if kind:
                _record(src, kind, value, number)


def _pairs(lines: list[str], *, yarn_v1: bool) -> Iterator[tuple[int, str, str]]:
    """``(line, key, value)`` from npmrc (``key=value``) or yarn v1 (``key value``) lines."""
    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if yarn_v1:
            try:
                parts = shlex.split(stripped, comments=True)
            except ValueError:
                continue
            if len(parts) == 2:
                yield number, parts[0], parts[1]
            continue
        key, sep, value = stripped.partition("=")
        if sep:
            yield number, key.strip(), value.strip().strip("'\"")


def _record(src: SourceFile, kind: str, value: str, line: int | None) -> None:
    value = value.strip()
    ref = env_reference(value)
    if ref:
        src.note_reference(ref, line=line or src.line_of(value))
    elif not is_placeholder(value):
        src.add(value, kind, Risk.CRITICAL, REASON, line=line)
