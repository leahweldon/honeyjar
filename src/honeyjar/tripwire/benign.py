"""Known benign readers: programs that open files to index, back up, sync or scan them.

A read by one of these is logged as ignored and does not notify. This is the
only list; docs/tripwire.md documents it.

- Endpoint Security (macOS) reports each process's code signature, so macOS
  readers are matched by signing ID, never by name. Any program can give
  itself any signing ID with an ad-hoc signature, so a match also requires an
  Apple platform binary or an executable in a folder that System Integrity
  Protection keeps read-only.
- inotify (Linux) reports no process. honeyjar finds one in ``/proc`` and
  knows only its name, so Linux readers are matched by name.

Editors and command-line tools are not on the macOS list: malware can start
``less`` or ``cat`` on a decoy, and a malicious editor extension runs under
the editor's signature.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from honeyjar.tripwire.alerts import ProcessInfo

ENDPOINT_SECURITY = "endpoint-security"

#: Apple signing IDs, checked with ``codesign -dv`` on macOS 26.6.
APPLE_SIGNING_IDS: dict[str, str] = {
    "com.apple.mds": "Spotlight",
    "com.apple.mds_stores": "Spotlight",
    "com.apple.mdworker": "Spotlight",
    "com.apple.mdworker_shared": "Spotlight",
    "com.apple.mdbulkimport": "Spotlight",
    "com.apple.corespotlightd": "Spotlight",
    "com.apple.backupd": "Time Machine",
    "com.apple.backupd-helper": "Time Machine",
    "com.apple.bird": "iCloud Drive",
    "com.apple.cloudd": "iCloud",
    "com.apple.fileproviderd": "File Provider",
    "com.apple.revisiond": "document versions",
    "com.apple.XProtectFramework.XProtect": "XProtect",
    "com.apple.XprotectFramework.AnalysisService": "XProtect",
    "com.apple.QuickLookDaemon": "Quick Look",
    "com.apple.quicklook.ThumbnailsAgent": "Quick Look thumbnails",
}

#: Folders that System Integrity Protection keeps read-only (XProtect is not a platform binary).
PROTECTED_PREFIXES = (
    "/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/",
)  # fmt: skip

#: Linux indexers, backup, sync and antivirus programs, and editors, by process name.
LINUX_NAMES = frozenset({
    "tracker-miner-fs", "tracker-miner-fs-3", "tracker-extract", "tracker-extract-3",
    "baloo_file", "baloo_file_extractor", "updatedb", "plocate", "mlocate", "locate",
    "deja-dup", "duplicity", "restic", "borg", "rsync", "rclone", "syncthing",
    "dropbox", "insync", "nextcloud", "owncloud", "megasync", "clamd", "clamscan",
    "clamdscan", "freshclam",
    "code", "code-insiders", "cursor", "vim", "nvim", "vi", "emacs", "nano", "gedit",
    "kate", "less", "more", "subl",
})  # fmt: skip


def _protected(exe: str | None) -> bool:
    return exe is not None and exe.startswith(PROTECTED_PREFIXES) and "/../" not in exe


def benign_reason(process: ProcessInfo | None, backend: str) -> str | None:
    """Why a read by ``process`` is benign, or None if it should alert."""
    if process is None:
        return None
    if backend == ENDPOINT_SECURITY:
        what = APPLE_SIGNING_IDS.get(process.signing_id or "")
        if what is None or not (process.platform_binary or _protected(process.exe)):
            return None
        return f"benign reader {process.signing_id} ({what})"
    if process.name in LINUX_NAMES:
        return f"benign reader {process.name}"
    return None
