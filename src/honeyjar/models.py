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


def _under(path: Path, base: Path, prefix: str) -> str | None:
    if path == base:
        return prefix
    if path.is_relative_to(base):
        return f"{prefix}/{path.relative_to(base).as_posix()}"
    return None


@dataclass(frozen=True, slots=True)
class PathView:
    """How paths are shown, so output never reveals a username or home location.

    Paths in the scanned home show as ``~/...``. Paths in the user's real home
    but outside the scanned one show as ``$HOME/...``. Anything else is shown
    as is.
    """

    home: Path
    real_home: Path | None = None

    def show(self, path: Path) -> str:
        shown = _under(path, self.home, "~")
        if shown is None and self.real_home is not None:
            shown = _under(path, self.real_home, "$HOME")
        return shown if shown is not None else str(path)


def home_label(typed: Path | None, home: Path, real_home: Path | None) -> str:
    """The scanned home for display: as typed if relative, else ``~``-based or absolute."""
    if typed is not None and not typed.is_absolute():
        return str(typed)
    if real_home is not None:
        shown = _under(home, real_home, "~")
        if shown is not None:
            return shown
    return str(home)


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
        key: bytes | None = None,
    ) -> Finding:
        """Build a finding from a raw value. Only the redacted form is kept.

        With ``key`` (the per-machine fingerprint key) the fingerprint is an HMAC.
        """
        redacted = redact(secret, kind=credential_type, location=str(path), key=key)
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

    def location(self, view: PathView) -> str:
        shown = view.show(self.path)
        return shown if self.line is None else f"{shown}:{self.line}"

    def to_dict(self, view: PathView) -> dict[str, Any]:
        return {
            "source": self.source,
            "credential_type": self.credential_type,
            "path": view.show(self.path),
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

    def location(self, view: PathView) -> str:
        shown = view.show(self.path)
        return shown if self.line is None else f"{shown}:{self.line}"

    def to_dict(self, view: PathView) -> dict[str, Any]:
        return {
            "source": self.source,
            "path": view.show(self.path),
            "line": self.line,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class Issue:
    """A problem that limited the scan, such as an unparsable file."""

    source: str
    path: Path | None
    message: str

    def to_dict(self, view: PathView) -> dict[str, Any]:
        return {
            "source": self.source,
            "path": None if self.path is None else view.show(self.path),
            "message": self.message,
        }


@dataclass(slots=True)
class ScanResult:
    home: Path
    real_home: Path | None = None
    #: How to name the scanned home in output (see :func:`home_label`).
    home_label: str = "~"
    #: Public identifier of the fingerprint key (see honeyjar.keys.key_id).
    key_id: str = ""
    findings: list[Finding] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    files_scanned: int = 0

    @property
    def view(self) -> PathView:
        return PathView(self.home, self.real_home)

    @property
    def has_critical(self) -> bool:
        return any(f.risk is Risk.CRITICAL for f in self.findings)

    def counts(self) -> dict[Risk, int]:
        counts = dict.fromkeys(Risk, 0)
        for finding in self.findings:
            counts[finding.risk] += 1
        return counts
