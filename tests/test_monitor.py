"""macOS live monitoring: benign readers, the root filter, eslogger parsing and launchd files.

No real eslogger, sudo or launchd: eslogger output comes from fixtures.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from honeyjar.tripwire import benign
from honeyjar.tripwire.alerts import AccessEvent, Alert, ProcessInfo
from honeyjar.tripwire.ui import alert_line

ES = benign.ENDPOINT_SECURITY
MDWORKER = ProcessInfo(
    pid=812, name="mdworker_shared",
    exe="/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework"
        "/Versions/A/Support/mdworker_shared",
    ppid=1, signing_id="com.apple.mdworker_shared", team_id=None, platform_binary=True,
)  # fmt: skip


# --- benign readers ---


def test_apple_platform_reader_is_benign_by_signing_id() -> None:
    assert benign.benign_reason(MDWORKER, ES) == (
        "benign reader com.apple.mdworker_shared (Spotlight)"
    )


@pytest.mark.parametrize(
    "process",
    [
        # an ad-hoc signature can claim any signing ID
        replace(MDWORKER, exe="/Users/x/Downloads/mdworker_shared", platform_binary=False),
        replace(MDWORKER, exe="/System/../Users/x/mdworker_shared", platform_binary=False),
        # never by name
        replace(MDWORKER, signing_id="a.out-55554944", platform_binary=False),
        replace(MDWORKER, signing_id=""),
        # editors and command-line tools can be driven by malware
        ProcessInfo(
            9,
            "Code Helper (Plugin)",
            "/Applications/Visual Studio Code.app/x",
            signing_id="com.microsoft.VSCode.helper.plugin",
            team_id="UBF8T346G9",
            platform_binary=False,
        ),
        ProcessInfo(10, "less", "/usr/bin/less", signing_id="com.apple.less", platform_binary=True),
    ],
)
def test_other_readers_alert_on_macos(process: ProcessInfo) -> None:
    assert benign.benign_reason(process, ES) is None


def test_protected_folder_counts_when_not_a_platform_binary() -> None:
    xprotect = ProcessInfo(
        77, "XProtect", "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/"
        "XProtect", signing_id="com.apple.XProtectFramework.XProtect", platform_binary=False,
    )  # fmt: skip
    assert benign.benign_reason(xprotect, ES) == (
        "benign reader com.apple.XProtectFramework.XProtect (XProtect)"
    )


def test_linux_readers_match_by_name() -> None:
    assert benign.benign_reason(ProcessInfo(5, "restic"), "inotify") == "benign reader restic"
    assert benign.benign_reason(ProcessInfo(5, "mdworker_shared"), "inotify") is None
    assert benign.benign_reason(None, "inotify") is None
    assert benign.benign_reason(None, ES) is None


def test_signing_ids_are_apple_ids() -> None:
    assert all(s.startswith("com.apple.") for s in benign.APPLE_SIGNING_IDS)


# --- alert text ---


def _alert(event: str, process: ProcessInfo | None, backend: str = ES) -> Alert:
    return Alert(
        time="2026-12-08T10:00:00Z", decoy="dotenv:~/projects/x/.env", event=event,
        backend=backend, process=None if process is None else process.as_dict(),
    )  # fmt: skip


def test_alert_shows_signing_id_parent_and_unsigned() -> None:
    worm = ProcessInfo(4242, "node", "/opt/homebrew/bin/node", ppid=4100,
                       parent_exe="/bin/zsh", responsible_pid=300, signing_id="",
                       platform_binary=False)  # fmt: skip
    alert = _alert("open", worm)
    assert alert_line(alert) == (
        "2026-12-08 10:00:00 UTC  dotenv:~/projects/x/.env opened (Endpoint Security), node pid "
        "4242 (/opt/homebrew/bin/node), signing ID unsigned, parent pid 4100 (/bin/zsh), "
        "responsible pid 300"
    )
    assert alert.summary == "dotenv:~/projects/x/.env was read by node (pid 4242, unsigned)"
    signed = _alert("copied", replace(worm, signing_id="com.example.tool", team_id="ABCDE12345"))
    assert "copied (Endpoint Security)" in alert_line(signed)
    assert "signing ID com.example.tool, team ABCDE12345" in alert_line(signed)
    assert signed.summary.endswith("was copied by node (pid 4242, com.example.tool)")


def test_process_dict_keeps_only_reported_fields() -> None:
    assert ProcessInfo(1, "cat").as_dict() == {"pid": 1, "name": "cat", "exe": None}
    assert AccessEvent("x", "open", datetime(2026, 1, 1, tzinfo=UTC), ES).process is None
