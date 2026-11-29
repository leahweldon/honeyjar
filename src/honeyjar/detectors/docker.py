"""Docker registry credentials."""

from __future__ import annotations

import base64
import binascii
from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_json, mapping, string
from honeyjar.models import Risk

REASON = "registry credential can push images"


class DockerDetector(Detector):
    name: ClassVar[str] = "docker"
    title: ClassVar[str] = "Docker"
    paths: ClassVar[tuple[str, ...]] = (".docker/config.json",)

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        data = mapping(load_json(src.text))
        if data.get("credsStore") or data.get("credHelpers"):
            src.note("uses a credential helper (good practice)", line=src.line_of("cred"))
        for entry in mapping(data.get("auths")).values():
            entry = mapping(entry)
            auth = string(entry.get("auth"))
            if auth:
                src.add(
                    _password(auth), "docker registry credential", Risk.CRITICAL, REASON,
                    locate=auth,
                )  # fmt: skip
            for field in ("identitytoken", "registrytoken"):
                token = string(entry.get(field))
                if token:
                    src.add(token, "docker identity token", Risk.CRITICAL, REASON)


def _password(auth: str) -> str:
    """Password from a base64 ``user:password`` auth field, or the raw field."""
    try:
        decoded = base64.b64decode(auth, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return auth
    _, sep, password = decoded.partition(":")
    return password if sep and password else auth
