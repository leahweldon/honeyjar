"""Run detectors and combine their reports."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from honeyjar.detectors import Detector, all_detectors
from honeyjar.detectors.base import ScanContext
from honeyjar.keys import key_id
from honeyjar.models import Finding, ScanResult


def run_scan(ctx: ScanContext, detectors: Sequence[Detector] | None = None) -> ScanResult:
    """Scan with every detector (or the given ones).

    Findings are de-duplicated by file, line and fingerprint, then ordered by
    detector, highest risk first.
    """
    detectors = list(detectors) if detectors is not None else all_detectors()
    order = {d.name: i for i, d in enumerate(detectors)}
    result = ScanResult(
        home=ctx.home,
        real_home=ctx.real_home,
        home_label=ctx.label,
        key_id=key_id(ctx.key) if ctx.key else "",
    )
    seen: set[tuple[Path, int | None, str]] = set()
    for detector in detectors:
        report = detector.scan(ctx)
        result.files_scanned += report.files
        for finding in report.findings:
            key = (finding.path, finding.line, finding.fingerprint)
            if key not in seen:
                seen.add(key)
                result.findings.append(finding)
        result.notes.extend(report.notes)
        result.issues.extend(report.issues)

    def sort_key(f: Finding) -> tuple[int, int, str, int]:
        return (order[f.source], -f.risk.rank, str(f.path), f.line or 0)

    result.findings.sort(key=sort_key)
    return result


def source_titles(detectors: Sequence[Detector] | None = None) -> dict[str, str]:
    return {d.name: d.title for d in (detectors or all_detectors())}
