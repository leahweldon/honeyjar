"""Kubernetes kubeconfig user credentials."""

from __future__ import annotations

from typing import ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_yaml, mapping, string
from honeyjar.models import Risk

REASON = "cluster credential"

_USER_FIELDS = {
    "token": ("kubernetes token", Risk.CRITICAL),
    "password": ("kubernetes password", Risk.CRITICAL),
    "client-key-data": ("kubernetes client key", Risk.CRITICAL),
}
_AUTH_PROVIDER_FIELDS = {
    "refresh-token": ("kubernetes refresh token", Risk.CRITICAL),
    "access-token": ("kubernetes token", Risk.HIGH),
    "id-token": ("kubernetes token", Risk.HIGH),
}


class KubeDetector(Detector):
    name: ClassVar[str] = "kube"
    title: ClassVar[str] = "Kubernetes"
    paths: ClassVar[tuple[str, ...]] = (".kube/config",)

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        users = mapping(load_yaml(src.text)).get("users")
        for entry in users if isinstance(users, list) else []:
            user = mapping(mapping(entry).get("user"))
            name = string(mapping(entry).get("name")) or "?"
            if "exec" in user:
                src.note(
                    f"user {name} uses an exec credential plugin (good practice)",
                    line=src.line_of("exec:"),
                )
            provider = mapping(mapping(user.get("auth-provider")).get("config"))
            for fields, table in ((_USER_FIELDS, user), (_AUTH_PROVIDER_FIELDS, provider)):
                for field, (kind, risk) in fields.items():
                    value = string(table.get(field))
                    if value:
                        src.add(value, kind, risk, f"{REASON} for user {name}")
