"""Secrets in AI coding tool and MCP server configs."""

from __future__ import annotations

from typing import Any, ClassVar, override

from honeyjar.detectors.base import Detector, ScanContext, SourceFile
from honeyjar.detectors.parsers import load_json, load_toml, load_yaml, walk_strings

REASON = "secret in an AI tool config, readable by coding agents and MCP servers"


class AiToolsDetector(Detector):
    name: ClassVar[str] = "ai_tools"
    title: ClassVar[str] = "AI tool configs"
    paths: ClassVar[tuple[str, ...]] = (
        ".claude.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/.credentials.json",
        ".config/Claude/claude_desktop_config.json",
        "Library/Application Support/Claude/claude_desktop_config.json",
        ".cursor/mcp.json",
        ".codeium/windsurf/mcp_config.json",
        ".codex/auth.json",
        ".codex/config.toml",
        ".gemini/settings.json",
        ".gemini/oauth_creds.json",
        ".continue/config.json",
        ".continue/config.yaml",
        ".config/github-copilot/hosts.json",
        ".config/github-copilot/apps.json",
        ".aider.conf.yml",
    )

    @override
    def parse(self, src: SourceFile, ctx: ScanContext) -> None:
        for key, value in walk_strings(_load(src)):
            src.add_value(key, value, REASON)


def _load(src: SourceFile) -> Any:
    suffix = src.path.suffix
    if suffix == ".toml":
        return load_toml(src.text)
    if suffix in {".yml", ".yaml"}:
        return load_yaml(src.text)
    return load_json(src.text)
