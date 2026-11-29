"""Helpers for detector tests. Homes are always temp directories."""

from __future__ import annotations

from pathlib import Path

from honeyjar.detectors.base import Detector, DetectorReport, ScanContext


def write_files(home: Path, files: dict[str, str | bytes], mode: int = 0o600) -> Path:
    home.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
        path.chmod(mode)
    return home.resolve()


def run(detector: Detector, home: Path, files: dict[str, str | bytes]) -> DetectorReport:
    return detector.scan(ScanContext.create(write_files(home, files)))


def summary(report: DetectorReport) -> list[tuple[str, str, int | None]]:
    """(credential type, risk, line) for each finding, in order."""
    return [(f.credential_type, f.risk.value, f.line) for f in report.findings]


def pem(label: str, body: str, headers: str = "") -> str:
    """A PEM block such as ``pem("OPENSSH ", body)``.

    Built at runtime so no private-key header appears literally in the source.
    """
    kind = f"{label}PRIVATE KEY-----"
    return f"-----BEGIN {kind}\n{headers}{body}\n-----END {kind}\n"
