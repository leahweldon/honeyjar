"""Azure CLI token caches and service principal secrets."""

from __future__ import annotations

from typing import Any, ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_json, mapping, string
from honeyjar.models import Risk

ACCESS = ("azure access token", Risk.HIGH, "short-lived cloud access token")
REFRESH = ("azure refresh token", Risk.CRITICAL, "refresh token grants ongoing cloud access")
PRINCIPAL = (
    "azure service principal secret",
    Risk.CRITICAL,
    "service principal secret grants cloud access",
)

# MSAL cache section -> classification. IdToken carries identity, not access.
_MSAL_SECTIONS = {"AccessToken": ACCESS, "RefreshToken": REFRESH}


class AzureDetector(Detector):
    name: ClassVar[str] = "azure"
    title: ClassVar[str] = "Azure"
    paths: ClassVar[tuple[str, ...]] = (
        ".azure/msal_token_cache.json",
        ".azure/accessTokens.json",
        ".azure/service_principal_entries.json",
    )

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        data = load_json(src.text)
        if src.path.name == "msal_token_cache.json":
            for section, classification in _MSAL_SECTIONS.items():
                for entry in mapping(mapping(data).get(section)).values():
                    _add(src, mapping(entry).get("secret"), classification)
        elif src.path.name == "accessTokens.json":
            for entry in _entries(data):
                _add(src, entry.get("accessToken"), ACCESS)
                _add(src, entry.get("refreshToken"), REFRESH)
        else:
            for entry in _entries(data):
                _add(src, entry.get("client_secret") or entry.get("accessToken"), PRINCIPAL)


def _entries(data: Any) -> list[dict[str, Any]]:
    return [mapping(e) for e in data] if isinstance(data, list) else []


def _add(src: SourceFile, value: Any, classification: tuple[str, Risk, str]) -> None:
    secret = string(value)
    if secret:
        src.add(secret, *classification)
