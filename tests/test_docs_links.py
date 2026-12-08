"""Every local link, image and heading anchor in the Markdown docs resolves.

Links to this repository on GitHub (``blob/main``, ``tree/main``, raw files and
workflow badges) are checked against the checkout. Other URLs are not fetched.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REPO = "leahweldon/honeyjar"
DOCS = sorted([*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")])
DOCS = [d for d in DOCS if d.name != "CLAUDE.local.md"]
_FENCE = re.compile(r"^(```|~~~).*?^\1", re.MULTILINE | re.DOTALL)
_INLINE_CODE = re.compile(r"`[^`\n]*`")
_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)|\b(?:src|srcset|href)=\"([^\"]+)\"")
_LOCAL_URL = re.compile(
    rf"https://(?:github\.com/{REPO}/(?:blob|tree)/main|"
    rf"raw\.githubusercontent\.com/{REPO}/main)/([^#?]*)(#[^?]*)?$"
)
_BADGE = re.compile(rf"https://github\.com/{REPO}/actions/workflows/([^/]+)(?:/badge\.svg)?$")


def slug(heading: str) -> str:
    """GitHub's heading anchor."""
    text = re.sub(r"[^\w\- ]", "", heading.strip().lower().replace("`", ""))
    return text.replace(" ", "-")


def anchors(path: Path) -> set[str]:
    found: set[str] = set()
    seen: dict[str, int] = {}
    for line in _FENCE.sub("", path.read_text(encoding="utf-8")).splitlines():
        match = re.match(r"#{1,6} (.+)", line)
        if match:
            base = slug(match.group(1))
            count = seen.get(base, 0)
            seen[base] = count + 1
            found.add(base if count == 0 else f"{base}-{count}")
    return found


def targets(doc: Path) -> list[str]:
    text = _INLINE_CODE.sub("", _FENCE.sub("", doc.read_text(encoding="utf-8")))
    return [m.group(1) or m.group(2) for m in _LINK.finditer(text)]


def problem(doc: Path, target: str) -> str | None:
    badge = _BADGE.match(target)
    if badge:
        workflow = ROOT / ".github/workflows" / badge.group(1)
        return None if workflow.is_file() else f"no workflow {badge.group(1)}"
    local = _LOCAL_URL.match(target)
    if local:
        path, anchor = ROOT / local.group(1), (local.group(2) or "")[1:]
    elif re.match(r"[a-z]+:", target):
        return None  # another site: not fetched
    else:
        rel, _, anchor = target.partition("#")
        path = ((doc.parent / rel) if rel else doc).resolve()
    shown = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path
    if not path.exists():
        return f"{shown} is missing"
    if anchor and path.suffix == ".md" and anchor not in anchors(path):
        return f"no heading #{anchor} in {shown}"
    return None


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: str(d.relative_to(ROOT)))
def test_links_resolve(doc: Path) -> None:
    broken = [f"{t}: {p}" for t in targets(doc) if (p := problem(doc, t))]
    assert broken == []


def test_readme_links_are_checked() -> None:
    found = targets(ROOT / "README.md")
    assert any("tripwire-notification.png" in t for t in found)
    assert any(t.endswith("#macos-tripwire-monitor-endpoint-security-live") for t in found)
    assert problem(ROOT / "README.md", "#no-such-heading") is not None
    assert problem(ROOT / "README.md", f"https://github.com/{REPO}/blob/main/nope.md") is not None


def test_slug() -> None:
    assert slug("macOS: `tripwire monitor` (Endpoint Security, live)") == (
        "macos-tripwire-monitor-endpoint-security-live"
    )
    assert slug("vault and exec") == "vault-and-exec"
