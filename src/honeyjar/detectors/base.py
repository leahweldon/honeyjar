"""Detector base class and the per-file helpers detectors use.

All file access goes through :meth:`Detector.scan`, which enforces the read
rules: stay inside the scanned home (or configured roots), never follow a
symlink out of it, skip oversized files, never open a tripwire decoy, and
never put file content into an error message.
"""

from __future__ import annotations

import json
import os
import stat
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import ClassVar

from honeyjar.discovery import DiscoveryLimits
from honeyjar.heuristics import EnvReference, SecretMatch, classify_value
from honeyjar.keys import load_or_create_key
from honeyjar.models import Finding, Issue, Note, Risk, home_label
from honeyjar.redact import fingerprint
from honeyjar.tripwire.registry import NO_DECOYS, DecoyIndex, decoy_index
from honeyjar.tripwire.tokens import is_decoy_value

MAX_FILE_BYTES = 10 * 1024 * 1024
_GLOB_CHARS = frozenset("*?[")


@dataclass(frozen=True, slots=True)
class ScanContext:
    home: Path
    roots: tuple[Path, ...]
    limits: DiscoveryLimits
    #: The user's own home, used only to keep it out of displayed paths.
    real_home: Path | None = None
    label: str = "~"
    #: Per-machine fingerprint key (see honeyjar.keys).
    key: bytes | None = None
    #: Tripwire decoys: whole files are never opened, embedded values never reported.
    decoys: DecoyIndex = NO_DECOYS

    @classmethod
    def create(
        cls,
        home: Path,
        roots: Iterable[Path] | None = None,
        limits: DiscoveryLimits | None = None,
        *,
        typed_home: Path | None = None,
        real_home: Path | None = None,
        key: bytes | None = None,
    ) -> ScanContext:
        """Resolve paths and load the fingerprint key.

        ``typed_home`` is ``--home`` as the user wrote it, for display. Without
        ``key``, the key at ``<home>/.honeyjar/key`` is loaded or created.
        """
        home = home.resolve()
        if key is None:
            key, _ = load_or_create_key(home)
        real = (real_home or Path.home()).resolve()
        resolved = tuple(dict.fromkeys(r.resolve() for r in roots or ())) or (home,)
        return cls(
            home=home,
            roots=resolved,
            limits=limits or DiscoveryLimits(),
            real_home=real,
            label=home_label(typed_home, home, real),
            key=key,
            decoys=decoy_index(home),
        )

    def allowed(self, path: Path) -> bool:
        """True if ``path``, after resolving symlinks, is inside home or a scan root."""
        target = path.resolve()
        return any(target.is_relative_to(base) for base in (self.home, *self.roots))

    def is_decoy_file(self, path: Path) -> bool:
        """True for a planted decoy file. Uses only the path, never the file's content."""
        return Path(os.path.realpath(path)) in self.decoys.paths

    def is_decoy_value(self, value: str) -> bool:
        """True for a tripwire decoy value (keyed tag or registry fingerprint)."""
        if self.key is None:
            return False
        value = value.strip()
        return is_decoy_value(value, self.key) or (
            fingerprint(value, self.key) in self.decoys.fingerprints
        )

    def expand_user(self, raw: str) -> Path | None:
        """Expand ``~`` against the scanned home (never the real one).

        Returns None for paths that would land outside the scanned home.
        """
        if raw == "~" or raw.startswith("~/"):
            path = self.home / raw[2:]
        elif Path(raw).is_absolute():
            path = Path(raw)
        else:
            return None
        return path if path.resolve().is_relative_to(self.home) else None


@dataclass(slots=True)
class DetectorReport:
    findings: list[Finding] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    files: int = 0


@dataclass
class SourceFile:
    """One file being parsed, plus helpers that record findings and notes."""

    source: str
    path: Path
    text: str
    key: bytes | None = None
    #: Fingerprints of tripwire decoy values, which are not reported.
    skip: frozenset[str] = frozenset()
    findings: list[Finding] = field(default_factory=list)
    notes: list[Note] = field(default_factory=list)

    @cached_property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    def line_of(self, needle: str) -> int | None:
        """1-based number of the first line containing ``needle``."""
        if not needle:
            return None
        escaped = json.dumps(needle)[1:-1]
        for number, line in enumerate(self.lines, start=1):
            if needle in line or escaped in line:
                return number
        return None

    def add(
        self,
        secret: str,
        credential_type: str,
        risk: Risk,
        reason: str,
        *,
        line: int | None = None,
        locate: str | None = None,
    ) -> None:
        if self.key is not None and is_decoy_value(secret, self.key):
            return
        if line is None:
            line = self.line_of(locate if locate is not None else secret)
        finding = Finding.create(
            secret,
            source=self.source,
            credential_type=credential_type,
            path=self.path,
            line=line,
            risk=risk,
            reason=reason,
            key=self.key,
        )
        if finding.fingerprint not in self.skip:
            self.findings.append(finding)

    def note(self, message: str, *, line: int | None = None) -> None:
        self.notes.append(Note(self.source, self.path, line, message))

    def note_reference(self, variable: str, *, line: int | None = None) -> None:
        self.note(f"uses ${{{variable}}} instead of a stored value", line=line)

    def add_value(
        self,
        name: str | None,
        value: str,
        reason: str,
        *,
        line: int | None = None,
    ) -> bool:
        """Classify ``name = value`` and record a finding or a note. True if a finding."""
        match classify_value(name, value):
            case SecretMatch(secret=secret, credential_type=kind, risk=risk):
                self.add(secret, kind, risk, reason, line=line, locate=value.strip())
                return True
            case EnvReference(variable=variable):
                self.note_reference(variable, line=line if line else self.line_of(value.strip()))
        return False


class Detector(ABC):
    """One credential source. Subclasses declare paths and implement :meth:`parse`."""

    name: ClassVar[str]
    title: ClassVar[str]
    #: Paths relative to home. Glob patterns are allowed.
    paths: ClassVar[tuple[str, ...]] = ()

    def candidates(
        self,
        ctx: ScanContext,
        issues: list[Issue],  # noqa: ARG002 - used by overrides
    ) -> Iterable[Path]:
        for pattern in self.paths:
            if _GLOB_CHARS & set(pattern):
                yield from sorted(ctx.home.glob(pattern))
            else:
                yield ctx.home / pattern

    @abstractmethod
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        """Record findings and notes for one file via ``src``."""

    def scan(self, ctx: ScanContext) -> DetectorReport:
        report = DetectorReport()
        seen: set[Path] = set()
        for path in self.candidates(ctx, report.issues):
            if not os.path.lexists(path):
                continue
            if not ctx.allowed(path):
                report.issues.append(
                    Issue(self.name, path, "skipped: resolves outside the scanned home")
                )
                continue
            resolved = path.resolve()
            if resolved in seen or ctx.is_decoy_file(resolved) or not resolved.is_file():
                continue
            seen.add(resolved)
            self._scan_file(path, ctx, report)
        return report

    def _scan_file(self, path: Path, ctx: ScanContext, report: DetectorReport) -> None:
        try:
            info = path.stat()
            if info.st_size > MAX_FILE_BYTES:
                report.issues.append(Issue(self.name, path, "skipped: larger than 10 MB"))
                return
            data = path.read_bytes()
        except OSError as exc:
            report.issues.append(
                Issue(self.name, path, f"could not read file ({type(exc).__name__})")
            )
            return
        report.files += 1
        src = SourceFile(self.name, path, data.decode("utf-8", errors="replace"), key=ctx.key,
                         skip=ctx.decoys.fingerprints)  # fmt: skip
        try:
            self.parse(src, ctx)
        except Exception as exc:
            # Parser messages can quote file content, so only the type is reported.
            report.issues.append(
                Issue(self.name, path, f"could not parse file ({type(exc).__name__})")
            )
        report.findings.extend(_apply_permissions(src.findings, info.st_mode))
        report.notes.extend(src.notes)


def permission_problem(mode: int) -> str | None:
    if os.name != "posix":
        return None
    if mode & stat.S_IROTH:
        return "file is world-readable"
    if mode & stat.S_IRGRP:
        return "file is group-readable"
    return None


def _apply_permissions(findings: list[Finding], mode: int) -> list[Finding]:
    problem = permission_problem(mode)
    if problem is None:
        return findings
    return [f.with_risk(f.risk.bumped(), problem) for f in findings]
