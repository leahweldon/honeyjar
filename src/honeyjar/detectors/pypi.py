"""PyPI upload credentials and package index passwords (pip, uv)."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_ini, load_toml, walk_strings
from honeyjar.heuristics import env_reference, is_placeholder, url_password
from honeyjar.models import Risk

INDEX_REASON = "package index credentials stored in plaintext"


class PypiDetector(Detector):
    name: ClassVar[str] = "pypi"
    title: ClassVar[str] = "PyPI / pip"
    paths: ClassVar[tuple[str, ...]] = (
        ".pypirc",
        ".config/pip/pip.conf",
        ".pip/pip.conf",
        ".config/uv/uv.toml",
    )

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        if src.path.name == ".pypirc":
            self._pypirc(src)
        elif src.path.suffix == ".toml":
            for _, value in walk_strings(load_toml(src.text)):
                _index_url(src, value)
        else:
            config = load_ini(src.text)
            for section in config.sections():
                for _, value in config.items(section):
                    for url in value.split():
                        _index_url(src, url)

    def _pypirc(self, src: SourceFile) -> None:
        config = load_ini(src.text)
        for section in config.sections():
            if section == "distutils" or not config.has_option(section, "password"):
                continue
            password = config.get(section, "password").strip()
            ref = env_reference(password)
            if ref:
                src.note_reference(ref, line=src.line_of(password))
                continue
            if is_placeholder(password):
                continue
            repository = config.get(section, "repository", fallback="")
            is_test = section == "testpypi" or "test.pypi.org" in repository
            username = config.get(section, "username", fallback="")
            kind = "pypi token" if username == "__token__" else "pypi password"
            if is_test:
                src.add(
                    password, kind, Risk.HIGH, "TestPyPI credential, cannot publish to pypi.org"
                )
            else:
                src.add(password, kind, Risk.CRITICAL, "can publish packages")


def _index_url(src: SourceFile, value: str) -> None:
    embedded = url_password(value)
    if embedded is None:
        return
    password, _ = embedded
    ref = env_reference(password)
    if ref:
        src.note_reference(ref, line=src.line_of(value))
    elif not is_placeholder(password):
        src.add(password, "package index password", Risk.HIGH, INDEX_REASON, locate=value)
