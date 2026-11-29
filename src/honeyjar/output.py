"""Rendering scan results. Only redacted fields ever reach the output."""

from __future__ import annotations

import json
from itertools import groupby
from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from honeyjar.models import Finding, Risk, ScanResult, display_path

JSON_SCHEMA_VERSION = 1

RISK_STYLES = {
    Risk.CRITICAL: "bold red",
    Risk.HIGH: "red",
    Risk.MEDIUM: "yellow",
    Risk.LOW: "cyan",
}


def visible(result: ScanResult, min_risk: Risk) -> list[Finding]:
    return [f for f in result.findings if f.risk.rank >= min_risk.rank]


def summary_line(result: ScanResult, min_risk: Risk) -> str:
    counts = result.counts()
    total = len(result.findings)
    files = f"{result.files_scanned} file{'s' if result.files_scanned != 1 else ''}"
    if total == 0:
        return f"No plaintext credentials found in {files}."
    by_risk = ", ".join(f"{counts[r]} {r.value}" for r in reversed(Risk))
    line = f"{total} finding{'s' if total != 1 else ''} in {files}: {by_risk}."
    hidden = total - len(visible(result, min_risk))
    if hidden:
        line += f" {hidden} below {min_risk.value} not shown."
    return line


def render_table(
    result: ScanResult, console: Console, *, min_risk: Risk, titles: dict[str, str]
) -> None:
    console.print(Text(f"Scanned {result.home}", style="dim"))
    shown = visible(result, min_risk)
    if shown:
        table = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
        table.add_column("Source", no_wrap=True)
        table.add_column("Risk", no_wrap=True)
        table.add_column("Type")
        table.add_column("Location", overflow="fold")
        table.add_column("Secret", no_wrap=True)
        # Only Reason flexes, so the other columns keep their natural width.
        table.add_column("Reason", ratio=1, min_width=16)
        for index, (source, group) in enumerate(groupby(shown, key=lambda f: f.source)):
            if index:
                table.add_section()
            for row, finding in enumerate(group):
                table.add_row(
                    Text(titles.get(source, source), style="bold") if row == 0 else Text(""),
                    Text(finding.risk.value, style=RISK_STYLES[finding.risk]),
                    Text(finding.credential_type),
                    Text(finding.location(result.home)),
                    _secret_cell(finding),
                    Text(finding.reason),
                )
        console.print(table)
    console.print(Text(summary_line(result, min_risk), style="bold"))
    if result.notes:
        console.print(Text("\nGood practice:", style="green"))
        for note in result.notes:
            where = display_path(note.path, result.home)
            where += f":{note.line}" if note.line else ""
            console.print(Text(f"  {where} {note.message}"))
    if result.issues:
        console.print(Text("\nWarnings:", style="yellow"))
        for issue in result.issues:
            where = f"{display_path(issue.path, result.home)}: " if issue.path else ""
            console.print(Text(f"  {where}{issue.message}"))


def _secret_cell(finding: Finding) -> Text:
    """Preview plus the fingerprint digest (the algorithm prefix is in JSON output)."""
    digest = finding.fingerprint.split(":", 1)[-1]
    return Text.assemble(finding.preview, " ", (digest, "dim"))


def to_json(result: ScanResult, *, min_risk: Risk) -> dict[str, Any]:
    shown = visible(result, min_risk)
    return {
        "schema_version": JSON_SCHEMA_VERSION,
        "home": str(result.home),
        "min_risk": min_risk.value,
        "summary": {
            "files_scanned": result.files_scanned,
            "findings": len(result.findings),
            "shown": len(shown),
            "by_risk": {r.value: n for r, n in result.counts().items()},
            "has_critical": result.has_critical,
        },
        "findings": [f.to_dict(result.home) for f in shown],
        "notes": [n.to_dict(result.home) for n in result.notes],
        "issues": [i.to_dict(result.home) for i in result.issues],
    }


def render_json(result: ScanResult, *, min_risk: Risk) -> str:
    return json.dumps(to_json(result, min_risk=min_risk), indent=2)
