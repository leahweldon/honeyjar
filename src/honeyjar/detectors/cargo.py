"""Cargo registry tokens."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_toml, mapping, string
from honeyjar.heuristics import is_placeholder
from honeyjar.models import Risk


class CargoDetector(Detector):
    name: ClassVar[str] = "cargo"
    title: ClassVar[str] = "Cargo"
    paths: ClassVar[tuple[str, ...]] = (".cargo/credentials.toml", ".cargo/credentials")

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        data = load_toml(src.text)
        tables = [mapping(data.get("registry"))]
        tables += [mapping(t) for t in mapping(data.get("registries")).values()]
        for table in tables:
            token = string(table.get("token"))
            if token and not is_placeholder(token):
                src.add(
                    token.strip(),
                    "cargo registry token",
                    Risk.CRITICAL,
                    "registry token can publish crates",
                )
