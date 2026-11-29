"""Report model and the terminal and Markdown renderers.

:func:`build_report` turns a scan result into display-ready rows: paths are
already shown relative to ``~`` and secrets are only previews and
fingerprints, so renderers cannot leak more than the scan output does.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from honeyjar import __version__
from honeyjar.advice import ROTATE, SOURCE_ADVICE, advice_for
from honeyjar.diff import Change, SnapshotDiff
from honeyjar.models import Risk, ScanResult
from honeyjar.output import RISK_STYLES
from honeyjar.score import Score, compute_score

LOCATIONS_WARNING = (
    "This report lists file locations and redacted fingerprints of your credentials. "
    "It contains no secret values, but share it with care."
)
REDACTION_NOTE = (
    "Secrets are redacted: each shows at most its first 4 characters and a fingerprint "
    "(the start of an HMAC-SHA256 keyed with a random key that never leaves this machine, "
    "so fingerprints cannot be used to test guessed values elsewhere)."
)


@dataclass(frozen=True, slots=True)
class SourceRow:
    title: str
    findings: int
    worst: Risk
    penalty: float


@dataclass(frozen=True, slots=True)
class FindingRow:
    source: str
    risk: Risk
    credential_type: str
    location: str
    preview: str
    fingerprint: str
    reason: str


@dataclass(frozen=True, slots=True)
class AdviceRow:
    title: str
    text: str
    count: int
    worst: Risk | None


@dataclass(frozen=True, slots=True)
class Report:
    generated_at: datetime
    version: str
    home_label: str
    files_scanned: int
    score: Score
    counts: dict[Risk, int]
    sources: tuple[SourceRow, ...]
    findings: tuple[FindingRow, ...]
    notes: tuple[str, ...]
    warnings: tuple[str, ...]
    advice: tuple[AdviceRow, ...]
    diff: SnapshotDiff | None

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def scanned_label(self) -> str:
        return "~" if self.home_label == "~" else f"{self.home_label} (shown as ~)"


def build_report(
    result: ScanResult,
    titles: dict[str, str],
    *,
    diff: SnapshotDiff | None = None,
    now: datetime | None = None,
    extra_warnings: tuple[str, ...] = (),
) -> Report:
    view = result.view
    score = compute_score((f.source, f.risk) for f in result.findings)
    findings = tuple(
        FindingRow(
            titles.get(f.source, f.source),
            f.risk,
            f.credential_type,
            f.location(view),
            f.preview,
            f.fingerprint,
            f.reason,
        )
        for f in result.findings
    )
    per_source: dict[str, list[Risk]] = {}
    for f in result.findings:
        per_source.setdefault(f.source, []).append(f.risk)
    sources = tuple(
        sorted(
            (
                SourceRow(
                    titles.get(name, name),
                    len(risks),
                    max(risks, key=lambda r: r.rank),
                    score.by_source[name],
                )
                for name, risks in per_source.items()
            ),
            key=lambda row: (-row.penalty, row.title),
        )
    )
    return Report(
        generated_at=(now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0),
        version=__version__,
        home_label=result.home_label,
        files_scanned=result.files_scanned,
        score=score,
        counts=result.counts(),
        sources=sources,
        findings=findings,
        notes=tuple(f"{n.location(view)} {n.message}" for n in result.notes),
        warnings=tuple(
            f"{view.show(i.path)}: {i.message}" if i.path else i.message for i in result.issues
        )
        + extra_warnings,
        advice=_advice(result, titles),
        diff=diff,
    )


def _advice(result: ScanResult, titles: dict[str, str]) -> tuple[AdviceRow, ...]:
    by_type: dict[str, list[Risk]] = {}
    for f in result.findings:
        by_type.setdefault(f.credential_type, []).append(f.risk)
    rows = [
        AdviceRow(kind, advice_for(kind), len(risks), max(risks, key=lambda r: r.rank))
        for kind, risks in by_type.items()
    ]
    rows.sort(key=lambda r: (-(r.worst.rank if r.worst else -1), -r.count, r.title))
    sources = Counter(f.source for f in result.findings)
    rows += [
        AdviceRow(titles.get(source, source), text, sources[source], None)
        for source, text in SOURCE_ADVICE.items()
        if sources[source]
    ]
    return tuple(rows)


def risk_summary(report: Report) -> str:
    return ", ".join(f"{report.counts[r]} {r.value}" for r in reversed(Risk))


def diff_summary(diff: SnapshotDiff) -> str:
    change = diff.score_change
    delta = f"+{change}" if change > 0 else str(change) if change < 0 else "±0"
    return (
        f"Score {diff.before.score} → {diff.after.score} ({delta}). "
        f"{len(diff.fixed)} fixed, {len(diff.new)} new, "
        f"{len(diff.risk_changed)} risk changed, {len(diff.unchanged)} unchanged."
    )


def change_risk(change: Change) -> str:
    if change.before and change.after and change.before is not change.after:
        return f"{change.before.value} → {change.after.value}"
    return change.risk.value


# --- terminal ----------------------------------------------------------------


def render_terminal(report: Report, console: Console) -> None:
    console.print(Text(f"Report for {report.scanned_label}", style="dim"))
    grade_style = "bold green" if report.score.grade in {"A", "B"} else "bold red"
    console.print(
        Text.assemble(
            "Score ",
            (f"{report.score.value}/100", "bold"),
            "  Grade ",
            (report.score.grade, grade_style),
        )
    )
    console.print(
        f"{report.total} findings in {report.files_scanned} files: {risk_summary(report)}."
    )
    if report.sources:
        table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
        for column in ("Source", "Findings", "Worst", "Penalty"):
            table.add_column(
                column, justify="right" if column in {"Findings", "Penalty"} else "left"
            )
        for row in report.sources:
            table.add_row(
                Text(row.title),
                str(row.findings),
                Text(row.worst.value, style=RISK_STYLES[row.worst]),
                f"{row.penalty:g}",
            )
        console.print(table)
    if report.diff:
        diff = report.diff
        console.print(Text(f"\nChanges {diff.before.id} → {diff.after.id}", style="bold"))
        console.print(diff_summary(diff))
        for label, changes in (
            ("Fixed", diff.fixed),
            ("New", diff.new),
            ("Risk changed", diff.risk_changed),
        ):
            for change in changes:
                console.print(
                    Text(
                        f"  {label}: {change.credential_type} at {', '.join(change.paths)} "
                        f"({change_risk(change)})"
                    )
                )
    for warning in report.warnings:
        console.print(Text(f"Warning: {warning}", style="yellow"))
    console.print(
        Text("\nUse --html <file> or --format markdown for findings and fix advice.", style="dim")
    )


# --- markdown ----------------------------------------------------------------


def _cell(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _code(text: str) -> str:
    return f"`{text.replace('`', '')}`"


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(" --- " for _ in headers) + "|"]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return lines


def render_markdown(report: Report) -> str:
    out = [
        "# honeyjar report",
        "",
        f"Generated {report.generated_at:%Y-%m-%d %H:%M} UTC by honeyjar {report.version} "
        f"for {_code(report.home_label)}"
        + ("" if report.home_label == "~" else " (shown as `~`)")
        + ".",
        "",
        f"**Score: {report.score.value}/100 (grade {report.score.grade})** · "
        f"{report.total} findings in {report.files_scanned} files.",
        "",
        "## Summary by risk",
        "",
        *_table(["Risk", "Findings"], [[r.value, str(report.counts[r])] for r in reversed(Risk)]),
        "",
    ]
    if report.sources:
        out += [
            "## Summary by source",
            "",
            *_table(
                ["Source", "Findings", "Worst risk", "Penalty"],
                [
                    [s.title, str(s.findings), s.worst.value, f"{s.penalty:g}"]
                    for s in report.sources
                ],
            ),
            "",
        ]
    if report.diff:
        diff = report.diff
        out += [f"## Changes since {diff.before.id}", "", diff_summary(diff), ""]
        for label, changes in (
            ("Fixed", diff.fixed),
            ("New", diff.new),
            ("Risk changed", diff.risk_changed),
        ):
            if changes:
                out += [f"### {label}", ""]
                out += [
                    f"- {c.credential_type} ({change_risk(c)}) at "
                    + ", ".join(_code(p) for p in c.paths)
                    for c in changes
                ]
                out.append("")
    if report.findings:
        out += [
            "## Findings",
            "",
            *_table(
                ["Risk", "Source", "Type", "Location", "Secret", "Reason"],
                [
                    [
                        f.risk.value,
                        f.source,
                        f.credential_type,
                        _code(f.location),
                        _code(f"{f.preview} {f.fingerprint}"),
                        f.reason,
                    ]
                    for f in report.findings
                ],
            ),
            "",
            "## How to fix",
            "",
            *[f"- **{a.title}** ({a.count}): {a.text}" for a in report.advice],
            f"- {ROTATE}",
            "",
        ]
    else:
        out += ["No plaintext credentials found.", ""]
    if report.notes:
        out += ["## Good practice", "", *[f"- {_code(n)}" for n in report.notes], ""]
    if report.warnings:
        out += ["## Warnings", "", *[f"- {w}" for w in report.warnings], ""]
    out += ["---", "", f"{REDACTION_NOTE} {LOCATIONS_WARNING}", ""]
    return "\n".join(out)
