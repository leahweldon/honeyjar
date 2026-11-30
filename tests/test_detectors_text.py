from __future__ import annotations

import json
from pathlib import Path

from honeyjar.detectors.ai_tools import AiToolsDetector
from honeyjar.detectors.base import ScanContext
from honeyjar.detectors.dotenv import DotenvDetector
from honeyjar.detectors.history import HistoryDetector
from honeyjar.detectors.shellrc import ShellRcDetector
from honeyjar.discovery import DiscoveryLimits
from tests.helpers import fp, run, summary, write_files


def test_dotenv_secrets_placeholders_and_references(tmp_path: Path) -> None:
    report = run(
        DotenvDetector(),
        tmp_path,
        {
            "app/.env": (
                "NODE_ENV=production\n"
                "DATABASE_URL=postgres://app:FAKE-dotenv-0001@db/app\n"
                "export GITHUB_TOKEN=FAKE-dotenv-0002\n"
                "NPM_TOKEN=${NPM_TOKEN}\n"
                "API_KEY='FAKE-dotenv-0003'\n"
            ),
            "app/.env.example": (
                "DATABASE_URL=postgres://user:password@localhost/app\n"
                "GITHUB_TOKEN=your-token-here\n"
                "API_KEY=\n"
            ),
            "app/node_modules/pkg/.env": "API_KEY=FAKE-dotenv-skipped\n",
        },
    )
    assert summary(report) == [
        ("database password", "high", 2),
        ("github token", "critical", 3),
        ("generic secret", "medium", 5),
    ]
    assert [(n.line, n.path.name) for n in report.notes] == [(4, ".env")]
    assert report.files == 2


def test_dotenv_uses_configured_roots_and_reports_truncation(tmp_path: Path) -> None:
    home = write_files(tmp_path / "home", {"a/.env": "API_KEY=FAKE-home-0001\n"})
    work = write_files(tmp_path / "work", {"b/.env": "API_KEY=FAKE-work-0002\n"})
    report = DotenvDetector().scan(ScanContext.create(home, roots=[work]))
    assert [f.fingerprint for f in report.findings] == [fp(home, "FAKE-work-0002")]

    limited = ScanContext.create(home, limits=DiscoveryLimits(max_entries=1))
    report = DotenvDetector().scan(limited)
    [issue] = report.issues
    assert "stopped early" in issue.message


def test_history_patterns(tmp_path: Path) -> None:
    report = run(
        HistoryDetector(),
        tmp_path,
        {
            ".zsh_history": (
                ": 1700000000:0;export GITHUB_TOKEN=FAKE-hist-0001\n"
                ": 1700000001:0;curl -H 'Authorization: Bearer FAKE-hist-0002' https://x\n"
                ": 1700000002:0;mysql -u root -pFAKE-hist-0003 app\n"
                ': 1700000003:0;OPENAI_API_KEY="FAKE-hist-0004" python run.py\n'
                ": 1700000004:0;psql postgres://u:FAKE-hist-0005@db/app\n"
                ": 1700000005:0;tool --password=FAKE-hist-0006 --token 'FAKE-hist-0007'\n"
                ": 1700000006:0;export NPM_TOKEN=$NPM_TOKEN\n"
                ": 1700000007:0;curl -H 'Authorization: Bearer $TOKEN' https://x\n"
                ": 1700000008:0;ls -la --color=auto\n"
                ": 1700000009:0;git push\n"
            ),
            ".local/share/fish/fish_history": (
                "- cmd: set -gx ANTHROPIC_API_KEY FAKE-hist-0008\n  when: 1700000000\n"
                "- cmd: curl -H 'Authorization: token changeme' https://x\n"
            ),
        },
    )
    assert summary(report) == [
        ("github token", "critical", 1),
        ("bearer token", "high", 2),
        ("database password", "high", 3),
        ("openai api key", "high", 4),
        ("database password", "high", 5),
        ("password", "medium", 6),
        ("generic secret", "medium", 6),
        ("anthropic api key", "high", 1),
    ]
    assert len(report.notes) == 1


def test_history_counts_a_value_once_per_line(tmp_path: Path) -> None:
    report = run(
        HistoryDetector(),
        tmp_path,
        {".bash_history": "API_TOKEN=FAKE-hist-0009 tool --token=FAKE-hist-0009\n"},
    )
    assert len(report.findings) == 1


def test_ai_tool_configs(tmp_path: Path) -> None:
    claude = {
        "numStartups": 3,
        "userID": "FAKE-user-id",
        "mcpServers": {
            "gh": {
                "command": "npx",
                "args": ["server", "--db", "postgres://u:FAKE-ai-0001@db/x"],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "FAKE-ai-0002", "LOG": "debug"},
            },
            "safe": {"env": {"API_KEY": "${API_KEY}"}},
        },
    }
    report = run(
        AiToolsDetector(),
        tmp_path,
        {
            ".claude.json": json.dumps(claude, indent=2),
            ".codex/config.toml": '[mcp_servers.x.env]\nSLACK_BOT_TOKEN = "FAKE-ai-0003"\n',
            ".aider.conf.yml": "openai-api-key: FAKE-ai-0004\nmodel: gpt\n",
            ".continue/config.yaml": "models:\n  - apiKey: FAKE-ai-0005\n",
        },
    )
    assert summary(report) == [
        ("database password", "high", 10),
        ("github token", "critical", 13),
        ("slack token", "high", 2),
        ("generic secret", "medium", 2),
        ("openai api key", "high", 1),
    ]
    assert "${API_KEY}" in report.notes[0].message
    assert fp(tmp_path, "FAKE-user-id") not in {f.fingerprint for f in report.findings}


def test_shell_startup_files(tmp_path: Path) -> None:
    report = run(
        ShellRcDetector(),
        tmp_path,
        {
            ".zshrc": (
                'export PATH="$HOME/bin:$PATH"\n'
                "export OPENAI_API_KEY=FAKE-rc-0001\n"
                "GITHUB_TOKEN='FAKE-rc-0002'\n"
                'export ANTHROPIC_API_KEY="$(security find-generic-password -w)"\n'
                "export NPM_TOKEN=${NPM_TOKEN}\n"
                "export STRIPE_SECRET_KEY=`cat ~/.stripe`\n"
                "alias ll='ls -la'\n"
            ),
            ".bashrc": "export SLACK_BOT_TOKEN=FAKE-rc-0003  # work\n",
        },
    )
    assert summary(report) == [
        ("openai api key", "high", 2),
        ("github token", "critical", 3),
        ("slack token", "high", 1),
    ]
    assert fp(tmp_path, "FAKE-rc-0003") == report.findings[2].fingerprint
