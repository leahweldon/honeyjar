"""Self-contained HTML report: no scripts, no external resources, strict CSP.

The only active content is one <style> element, allowed by its SHA-256 hash
in the Content-Security-Policy. Per-report values (score ring, risk bar) are
written into that stylesheet as CSS variables, so no inline style attributes
are needed. Every piece of text is HTML-escaped.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterable, Sequence
from html import escape

from honeyjar.advice import ROTATE
from honeyjar.diff import Change
from honeyjar.models import Risk
from honeyjar.report import (
    LOCATIONS_WARNING,
    REDACTION_NOTE,
    Report,
    change_risk,
    risk_summary,
)

_BASE_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f7f9; --surface: #ffffff; --surface-2: #f0f2f5; --text: #1d2330;
  --muted: #5d6676; --border: #dde1e7; --track: #e6e9ee; --accent: #b7791f;
  --critical: #c62828; --high: #e65100; --medium: #b58105; --low: #2e7d9a;
  --critical-bg: #fdecec; --high-bg: #fff1e6; --medium-bg: #fff8e1; --low-bg: #e8f4f8;
  --good: #2e7d32; --good-bg: #e9f5ea;
  --grade-a: #2e7d32; --grade-b: #558b2f; --grade-c: #b58105; --grade-d: #e65100;
  --grade-f: #c62828;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #12151b; --surface: #1b2029; --surface-2: #222833; --text: #e6e9ef;
    --muted: #9aa3b2; --border: #2e3542; --track: #2b3240; --accent: #e0a63a;
    --critical: #ff6b6b; --high: #ff9e57; --medium: #f2c94c; --low: #6cc4e0;
    --critical-bg: #3a1f22; --high-bg: #3a2818; --medium-bg: #36301a; --low-bg: #19313a;
    --good: #7bd389; --good-bg: #1d3323;
    --grade-a: #7bd389; --grade-b: #b5d96b; --grade-c: #f2c94c; --grade-d: #ff9e57;
    --grade-f: #ff6b6b;
  }
}
* { box-sizing: border-box; }
html { background: var(--bg); }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
main { max-width: 1120px; margin: 0 auto; padding: 32px 20px 48px; }
h1 { font-size: 1.75rem; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 1.15rem; margin: 0 0 14px; }
h3 { font-size: 0.95rem; margin: 18px 0 8px; color: var(--muted); }
p { margin: 0; }
code, .mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.86em;
}
.eyebrow {
  color: var(--accent); font-weight: 700; letter-spacing: 0.02em; font-size: 0.8rem;
}
.meta { color: var(--muted); margin-top: 2px; }
header { margin-bottom: 24px; }
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
  padding: 22px; margin-bottom: 20px;
}
.hero { display: grid; grid-template-columns: auto 1fr; gap: 28px; align-items: center; }
.ring {
  width: 148px; height: 148px; border-radius: 50%; display: grid; place-items: center;
  background: conic-gradient(var(--ring) calc(var(--pct) * 1%), var(--track) 0);
}
.ring-inner {
  width: 116px; height: 116px; border-radius: 50%; background: var(--surface);
  display: grid; place-items: center; text-align: center;
}
.score { font-size: 2.6rem; font-weight: 750; line-height: 1; }
.out { display: block; color: var(--muted); font-size: 0.8rem; }
.grade-line { font-size: 1.1rem; margin-bottom: 4px; }
.grade { font-weight: 800; color: var(--ring); }
.stats {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin: 16px 0 12px;
}
.stat { border-radius: 10px; padding: 10px 12px; }
.stat b { display: block; font-size: 1.4rem; line-height: 1.2; }
.stat span { font-size: 0.8rem; }
.bar { display: flex; height: 10px; border-radius: 6px; overflow: hidden; background: var(--track); }
.seg { display: block; }
.r-critical { color: var(--critical); background: var(--critical-bg); }
.r-high { color: var(--high); background: var(--high-bg); }
.r-medium { color: var(--medium); background: var(--medium-bg); }
.r-low { color: var(--low); background: var(--low-bg); }
.seg.r-critical { background: var(--critical); }
.seg.r-high { background: var(--high); }
.seg.r-medium { background: var(--medium); }
.seg.r-low { background: var(--low); }
.pill {
  display: inline-block; border-radius: 999px; padding: 1px 9px; font-size: 0.78rem;
  font-weight: 650; white-space: nowrap;
}
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th {
  font-size: 0.8rem; color: var(--muted);
  font-weight: 650;
}
tbody tr:nth-child(even) td { background: var(--surface-2); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
td.loc { word-break: break-all; }
.fp { color: var(--muted); }
.changes { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 6px; }
.fixed { color: var(--good); background: var(--good-bg); }
.neutral { background: var(--surface-2); }
.delta-up { color: var(--good); font-weight: 700; }
.delta-down { color: var(--critical); font-weight: 700; }
details summary { cursor: pointer; color: var(--muted); margin-top: 14px; }
.advice { margin: 0; padding: 0; list-style: none; }
.advice li { padding: 10px 0; border-bottom: 1px solid var(--border); }
.advice li:last-child { border-bottom: 0; }
.advice b { display: inline-block; min-width: 0; }
.muted { color: var(--muted); }
ul.plain { margin: 0; padding-left: 18px; }
footer { color: var(--muted); font-size: 0.85rem; margin-top: 8px; }
.notice {
  border-left: 4px solid var(--accent); padding: 10px 14px; background: var(--surface);
  border-radius: 6px; margin-bottom: 10px;
}
@media (max-width: 720px) {
  .hero { grid-template-columns: 1fr; justify-items: center; text-align: center; }
  .stats, .changes { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media print {
  .card { break-inside: avoid; }
}
""".strip()


def label(text: str) -> str:
    """Sentence case: capitalise the first letter only."""
    return text[:1].upper() + text[1:]


def _e(text: object) -> str:
    return escape(str(text), quote=True)


def _risk_pill(risk: Risk) -> str:
    return f'<span class="pill r-{risk.value}">{_e(risk.value)}</span>'


def _dynamic_css(report: Report) -> str:
    grade = report.score.grade.lower()
    rules = [f".ring {{ --pct: {report.score.value}; --ring: var(--grade-{grade}); }}"]
    rules.append(f".grade {{ --ring: var(--grade-{grade}); }}")
    for risk in Risk:
        count = report.counts[risk]
        rule = f"flex-grow: {count};" if count else "display: none;"
        rules.append(f".seg.r-{risk.value} {{ {rule} }}")
    return "\n".join(rules)


def stylesheet(report: Report) -> str:
    return _BASE_CSS + "\n" + _dynamic_css(report) + "\n"


def csp(style: str) -> str:
    digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode()
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{digest}'; "
        "img-src 'none'; font-src 'none'; connect-src 'none'; "
        "base-uri 'none'; form-action 'none'"
    )


def _table(headers: Sequence[tuple[str, str]], rows: Iterable[Sequence[str]]) -> str:
    head = "".join(f'<th class="{cls}">{_e(h)}</th>' if cls else f"<th>{_e(h)}</th>"
                   for h, cls in headers)  # fmt: skip
    body = "".join("<tr>" + "".join(row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _td(content: str, cls: str = "") -> str:
    return f'<td class="{cls}">{content}</td>' if cls else f"<td>{content}</td>"


def _hero(report: Report) -> str:
    stats = "".join(
        f'<div class="stat r-{r.value}"><b>{report.counts[r]}</b><span>{_e(label(r.value))}</span></div>'
        for r in reversed(Risk)
    )
    segments = "".join(f'<span class="seg r-{r.value}"></span>' for r in reversed(Risk))
    return f"""
<section class="card hero" aria-label="Score">
  <div class="ring" role="img" aria-label="Score {report.score.value} out of 100">
    <div class="ring-inner"><div><span class="score">{report.score.value}</span><span class="out">out of 100</span></div></div>
  </div>
  <div>
    <p class="grade-line">Grade <span class="grade">{_e(report.score.grade)}</span></p>
    <p class="muted">{report.total} findings in {report.files_scanned} files · {_e(risk_summary(report))}</p>
    <div class="stats">{stats}</div>
    <div class="bar" aria-hidden="true">{segments}</div>
  </div>
</section>"""


def _change_rows(changes: Sequence[Change]) -> str:
    rows = [
        [
            _td(_risk_pill(c.risk) if not (c.before and c.after) else _e(change_risk(c))),
            _td(_e(c.credential_type)),
            _td("<br>".join(f"<code>{_e(p)}</code>" for p in c.paths), "loc"),
            _td(f'<code class="fp">{_e(c.fingerprint)}</code>'),
        ]
        for c in changes
    ]
    return _table([("Risk", ""), ("Type", ""), ("Location", ""), ("Fingerprint", "")], rows)


def _diff(report: Report) -> str:
    diff = report.diff
    if diff is None:
        return ""
    change = diff.score_change
    if change > 0:
        delta = f'<span class="delta-up">+{change}</span>'
    elif change < 0:
        delta = f'<span class="delta-down">{change}</span>'
    else:
        delta = '<span class="muted">±0</span>'
    cards = "".join(
        f'<div class="stat {cls}"><b>{len(items)}</b><span>{_e(label)}</span></div>'
        for label, items, cls in (
            ("Fixed", diff.fixed, "fixed"),
            ("New", diff.new, "r-critical"),
            ("Risk changed", diff.risk_changed, "r-medium"),
            ("Unchanged", diff.unchanged, "neutral"),
        )
    )
    parts = [
        '<section class="card" aria-label="Changes">',
        "<h2>Before and after</h2>",
        f'<p class="muted">Snapshot <code>{_e(diff.before.id)}</code> → '
        f"<code>{_e(diff.after.id)}</code>. Score {diff.before.score} → {diff.after.score} "
        f"({delta}).</p>",
        f'<div class="changes">{cards}</div>',
    ]
    for label, items in (
        ("Fixed", diff.fixed),
        ("New", diff.new),
        ("Risk changed", diff.risk_changed),
    ):
        if items:
            parts += [f"<h3>{_e(label)}</h3>", _change_rows(items)]
    if diff.unchanged:
        parts += [
            f"<details><summary>{len(diff.unchanged)} unchanged</summary>",
            _change_rows(diff.unchanged),
            "</details>",
        ]
    parts.append("</section>")
    return "\n".join(parts)


def _sources(report: Report) -> str:
    if not report.sources:
        return ""
    rows = [
        [
            _td(_e(s.title)),
            _td(str(s.findings), "num"),
            _td(_risk_pill(s.worst)),
            _td(f"{s.penalty:g}", "num"),
        ]
        for s in report.sources
    ]
    table = _table(
        [("Source", ""), ("Findings", "num"), ("Worst risk", ""), ("Score penalty", "num")], rows
    )
    return f'<section class="card" aria-label="Sources"><h2>By source</h2>{table}</section>'


def _findings(report: Report) -> str:
    if not report.findings:
        return (
            '<section class="card"><h2>Findings</h2>'
            '<p class="muted">No plaintext credentials found.</p></section>'
        )
    rows = [
        [
            _td(_risk_pill(f.risk)),
            _td(_e(f.source)),
            _td(_e(f.credential_type)),
            _td(f"<code>{_e(f.location)}</code>", "loc"),
            _td(f'<code>{_e(f.preview)}</code> <code class="fp">{_e(f.fingerprint)}</code>'),
            _td(_e(f.reason)),
        ]
        for f in report.findings
    ]
    table = _table(
        [("Risk", ""), ("Source", ""), ("Type", ""), ("Location", ""), ("Secret", ""),
         ("Reason", "")],
        rows,
    )  # fmt: skip
    return f'<section class="card" aria-label="Findings"><h2>Findings</h2>{table}</section>'


def _advice(report: Report) -> str:
    if not report.advice:
        return ""
    items = "".join(
        f"<li>{_risk_pill(a.worst) + ' ' if a.worst else ''}<b>{_e(a.title)}</b>"
        f' <span class="muted">({a.count})</span><br>{_e(a.text)}</li>'
        for a in report.advice
    )
    return (
        '<section class="card" aria-label="How to fix"><h2>How to fix</h2>'
        f'<ul class="advice">{items}<li class="muted">{_e(ROTATE)}</li></ul></section>'
    )


def _extras(report: Report) -> str:
    parts = []
    if report.notes:
        items = "".join(f"<li><code>{_e(n)}</code></li>" for n in report.notes)
        parts.append(
            f'<section class="card"><h2>Good practice</h2><ul class="plain">{items}</ul></section>'
        )
    if report.warnings:
        items = "".join(f"<li>{_e(w)}</li>" for w in report.warnings)
        parts.append(
            f'<section class="card"><h2>Warnings</h2><ul class="plain">{items}</ul></section>'
        )
    return "\n".join(parts)


def render_html(report: Report) -> str:
    style = stylesheet(report)
    scanned = "~" if report.home_label == "~" else f"{report.home_label} (shown as ~)"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_e(csp(style))}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>honeyjar report · {report.score.value}/100</title>
<style>{style}</style>
</head>
<body>
<main>
<header>
  <p class="eyebrow">honeyjar report</p>
  <h1>Credential hygiene</h1>
  <p class="meta"><code>{_e(scanned)}</code> · {report.generated_at:%Y-%m-%d %H:%M} UTC · honeyjar {_e(report.version)}</p>
</header>
{_hero(report)}
{_diff(report)}
{_sources(report)}
{_findings(report)}
{_advice(report)}
{_extras(report)}
<footer>
  <p class="notice">{_e(LOCATIONS_WARNING)}</p>
  <p>{_e(REDACTION_NOTE)}</p>
</footer>
</main>
</body>
</html>
"""
