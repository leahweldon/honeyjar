"""RubyGems API keys."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_yaml, mapping, string
from honeyjar.heuristics import is_placeholder
from honeyjar.models import Risk


class GemDetector(Detector):
    name: ClassVar[str] = "gem"
    title: ClassVar[str] = "RubyGems"
    paths: ClassVar[tuple[str, ...]] = (".gem/credentials", ".local/share/gem/credentials")

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        # Keys are :rubygems_api_key or a host URL; every value is an API key.
        for value in mapping(load_yaml(src.text)).values():
            key = string(value)
            if key and not is_placeholder(key):
                src.add(key.strip(), "rubygems api key", Risk.CRITICAL, "API key can publish gems")
