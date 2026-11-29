"""Google Cloud application default credentials."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_json, mapping, string
from honeyjar.models import Risk


class GcloudDetector(Detector):
    name: ClassVar[str] = "gcloud"
    title: ClassVar[str] = "Google Cloud"
    paths: ClassVar[tuple[str, ...]] = (
        ".config/gcloud/application_default_credentials.json",
        ".config/gcloud/legacy_credentials/*/adc.json",
    )

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        data = mapping(load_json(src.text))
        kind = data.get("type")
        if kind == "authorized_user":
            refresh = string(data.get("refresh_token"))
            client_secret = string(data.get("client_secret"))
            if refresh:
                src.add(
                    refresh, "gcloud refresh token", Risk.CRITICAL,
                    "refresh token grants ongoing cloud access",
                )  # fmt: skip
            if client_secret:
                src.add(
                    client_secret, "oauth client secret", Risk.MEDIUM,
                    "OAuth client secret paired with the refresh token",
                )  # fmt: skip
        elif kind == "service_account":
            key = string(data.get("private_key"))
            if key:
                src.add(
                    key, "gcp service account key", Risk.CRITICAL,
                    "service account private key does not expire",
                    locate=key.splitlines()[0],
                )  # fmt: skip
