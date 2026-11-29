"""Scan result types. None of them hold raw secret values."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from honeyjar.redact import redact


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    def bumped(self) -> Risk:
        """The next level up, capped at critical."""
        return _BY_RANK[min(self.rank + 1, _RANK[Risk.CRITICAL])]


_RANK = {Risk.LOW: 0, Risk.MEDIUM: 1, Risk.HIGH: 2, Risk.CRITICAL: 3}
_BY_RANK = {rank: risk for risk, rank in _RANK.items()}


def display_path(path: Path, home: Path) -> str:
    """``~/...`` for paths inside ``home``, otherwise the absolute path."""
    try:
        return "~/" + path.relative_to(home).as_posix()
    except ValueError:
        return str(path)


@dataclass(frozen=True, slots=True)
class Finding:
    source: str
    credential_type: str
    path: Path
    line: int | None
    risk: Risk
    reason: str
    preview: str
    fingerprint: str

    @classmethod
    def create(
        cls,
        secret: str,
        *,
        source: str,
        credential_type: str,
        path: Path,
        line: int | None,
        risk: Risk,
        reason: str,
    ) -> Finding:
        """Build a finding from a raw value. Only the redacted form is kept."""
        redacted = redact(secret, kind=credential_type, location=str(path))
        return cls(
            source=source,
            credential_type=credential_type,
            path=path,
            line=line,
            risk=risk,
            reason=reason,
            preview=redacted.preview,
            fingerprint=redacted.fingerprint,
        )

    def with_risk(self, risk: Risk, extra_reason: str) -> Finding:
        return replace(self, risk=risk, reason=f"{self.reason}; {extra_reason}")

    def location(self, home: Path) -> str:
        shown = display_path(self.path, home)
        return shown if self.line is None else f"{shown}:{self.line}"

    def to_dict(self, home: Path) -> dict[str, Any]:
        return {
            "source": self.source,
            "credential_type": self.credential_type,
            "path": str(self.path),
            "display_path": display_path(self.path, home),
            "line": self.line,
            "risk": self.risk.value,
            "reason": self.reason,
            "preview": self.preview,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True, slots=True)
class Note:
    """Something worth knowing that is not a finding, such as good practice."""

    source: str
    path: Path
    line: int | None
    message: str

    def to_dict(self, home: Path) -> dict[str, Any]:
        return {
            "source": self.source,
            "path": str(self.path),
            "display_path": display_path(self.path, home),
            "line": self.line,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class Issue:
    """A problem that limited the scan, such as an unparsable file."""

    source: str
    path: Path | None
    message: str

    def to_dict(self, home: Path) -> dict[str, Any]:
        return {
            "source": self.source,
            "path": None if self.path is None else str(self.path),
            "display_path": None if self.path is None else display_path(self.path, home),
            "message": self.message,
        }


@dataclass(slots=True)
class ScanResult:
    home: Path
    findings: list[Finding] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    files_scanned: int = 0

    @property
    def has_critical(self) -> bool:
        return any(f.risk is Risk.CRITICAL for f in self.findings)

    def counts(self) -> dict[Risk, int]:
        counts = dict.fromkeys(Risk, 0)
        for finding in self.findings:
            counts[finding.risk] += 1
        return counts
