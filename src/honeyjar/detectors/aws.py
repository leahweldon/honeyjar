"""AWS CLI credentials and SSO token cache."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_ini, load_json, mapping, string
from honeyjar.heuristics import is_placeholder
from honeyjar.models import Risk


class AwsDetector(Detector):
    name: ClassVar[str] = "aws"
    title: ClassVar[str] = "AWS"
    paths: ClassVar[tuple[str, ...]] = (".aws/credentials", ".aws/config", ".aws/sso/cache/*.json")

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        if src.path.suffix == ".json":
            _sso_cache(src)
            return
        config = load_ini(src.text)
        for section in config.sections():
            values = dict(config.items(section))
            if "credential_process" in values:
                src.note(
                    f"[{section}] uses credential_process (good practice)",
                    line=src.line_of("credential_process"),
                )
            secret = values.get("aws_secret_access_key", "").strip()
            session = values.get("aws_session_token", "").strip()
            if secret and not is_placeholder(secret):
                if session:
                    risk, reason = Risk.HIGH, "temporary access key with a session token"
                else:
                    risk, reason = Risk.CRITICAL, "long-lived cloud access key"
                src.add(secret, "aws secret access key", risk, reason)
            if session and not is_placeholder(session):
                src.add(session, "aws session token", Risk.HIGH, "temporary session token")


def _sso_cache(src: SourceFile) -> None:
    data = mapping(load_json(src.text))
    access = string(data.get("accessToken"))
    refresh = string(data.get("refreshToken"))
    if access:
        src.add(access, "aws sso access token", Risk.HIGH, "short-lived SSO access token")
    if refresh:
        src.add(refresh, "aws sso refresh token", Risk.CRITICAL, "refresh token renews SSO access")
