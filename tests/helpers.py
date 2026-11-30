"""Helpers for detector tests. Homes are always temp directories."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from honeyjar.detectors.base import Detector, DetectorReport, ScanContext
from honeyjar.keys import load_or_create_key
from honeyjar.redact import fingerprint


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


def fp(home: Path, value: str) -> str:
    """The fingerprint ``value`` gets when scanning ``home`` (keyed with its key)."""
    key, _ = load_or_create_key(home.resolve())
    return fingerprint(value, key=key)


def summary(report: DetectorReport) -> list[tuple[str, str, int | None]]:
    """(credential type, risk, line) for each finding, in order."""
    return [(f.credential_type, f.risk.value, f.line) for f in report.findings]


def pem(label: str, body: str, headers: str = "") -> str:
    """A PEM block such as ``pem("OPENSSH ", body)``.

    Built at runtime so no private-key header appears literally in the source.
    """
    kind = f"{label}PRIVATE KEY-----"
    return f"-----BEGIN {kind}\n{headers}{body}\n-----END {kind}\n"


def column_cells(output: str, column: str, next_column: str | None, row_key: str) -> list[str]:
    """Reassemble the cells of one column from a rendered Rich table.

    ``row_key`` names a column that is non-empty only on the first line of
    each row, so wrapped lines can be joined back into whole cells.
    ``next_column`` None means the column runs to the end of the line.
    """
    lines = output.splitlines()
    header = next(i for i, ln in enumerate(lines) if column in ln and (next_column or column) in ln)
    head = lines[header]
    start = head.index(column)
    end = head.index(next_column) if next_column else None
    key_start = head.index(row_key)
    key_end = key_start + len(row_key)
    cells: list[str] = []
    for line in lines[header + 2 :]:
        if not line.strip():
            break
        if line[key_start:key_end].strip():
            cells.append("")
        if cells:
            cells[-1] += line[start:end].strip()
    return cells


#: ``--version`` output in each tool's format.
VERSION_OUTPUT = {
    "npm": "{v}",
    "pnpm": "{v}",
    "bun": "{v}",
    "pip": "pip {v} from /fake/site-packages/pip (python 3.12)",
    "pip3": "pip {v} from /fake/site-packages/pip (python 3.12)",
    "uv": "uv {v} (0123abcd 2026-11-01)",
}


def fake_tools(bin_dir: Path, versions: dict[str, str]) -> Callable[[str], str | None]:
    """Write fake executables and return a ``find_tool`` replacement for them.

    Each prints its version like the real tool. A version of ``""`` prints
    nothing useful; ``"slow"`` sleeps past the timeout. ``yarn`` records that
    it was run in ``bin_dir/yarn-was-run`` (honeyjar must never run it).
    """
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name, version in versions.items():
        if name == "yarn":
            body = f'touch "{bin_dir / "yarn-was-run"}"\necho 4.12.0'
        elif version == "slow":
            body = "sleep 5\necho 1.0.0"
        elif version == "":
            body = "echo 'not a version'"
        else:
            body = f"echo '{VERSION_OUTPUT[name].format(v=version)}'"
        script = bin_dir / name
        script.write_text(f"#!/bin/sh\n{body}\n")
        script.chmod(0o755)

    def find(command: str) -> str | None:
        path = bin_dir / command
        return str(path) if path.exists() else None

    return find
