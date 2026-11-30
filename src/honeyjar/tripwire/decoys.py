"""Where decoys go and what they look like.

Four kinds, chosen to sit where credential-harvesting malware looks without
changing how real tools behave:

- ``aws``: an extra ``[backup-admin]`` profile in ``~/.aws/credentials``.
  The AWS CLI and SDKs use a named profile only when asked for it.
- ``npm``: a registry and token for an unused scope in ``~/.npmrc``. npm
  sends the token only to that scope's registry, on a ``.internal`` host
  (reserved for private use, never resolvable on the internet).
- ``token-file``: ``~/.config/<tool>/token`` holding a GitHub-shaped token,
  for a tool name that is not installed.
- ``dotenv``: a production-looking ``.env`` in a new project folder next to
  your other projects. Tools that look for ``.env`` in parent folders never
  find it there.

The first two share a file with real settings, so honeyjar cannot watch
them without alerting every time npm or the AWS CLI runs; they are bait
(and the place for a canarytokens.org key). The last two are whole files,
watched by ``tripwire watch`` and ``tripwire check``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from honeyjar.detectors.parsers import load_ini
from honeyjar.tripwire import tokens

KINDS = ("aws", "npm", "token-file", "dotenv")
AWS_PROFILES = ("backup-admin", "prod-backup", "ops-admin")
NPM_SCOPES = (("billing-internal", "npm.billing.internal"),
              ("platform-internal", "npm.platform.internal"),
              ("release-internal", "npm.release.internal"))  # fmt: skip
TOOLS = ("release-bot", "deploy-hooks", "ci-publisher")
PROJECT_DIRS = ("projects", "code", "src", "dev", "Developer", "repos", "workspace", "git")
PROJECT_NAMES = ("legacy-billing-api", "billing-api-old", "payments-legacy")
_HEADER = re.compile(r"^\s*\[\s*([^\]]+?)\s*\]\s*$")
_AWS_KEY_ID = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")


@dataclass(frozen=True, slots=True)
class PlannedDecoy:
    id: str
    kind: str
    path: Path
    whole_file: bool
    change: str
    reason: str
    detail: str
    #: Text appended to the file, or the whole file for whole-file decoys.
    content: bytes = field(repr=False)
    values: tuple[str, ...] = field(repr=False)
    creates: bool = False
    note: str = ""

    def edit(self, data: bytes) -> bytes:
        if self.whole_file or not data:
            return self.content
        sep = b"" if data.endswith(b"\n") else b"\n"
        return data + sep + b"\n" + self.content


@dataclass(frozen=True, slots=True)
class Canary:
    """AWS keys generated at canarytokens.org, which alert by email when used."""

    access_key_id: str
    secret_access_key: str = field(repr=False)


def read_canary(text: str) -> Canary:
    """The first profile with an access key ID and secret in an AWS credentials file."""
    try:
        config = load_ini(text)
    except Exception:  # configparser raises several types
        raise ValueError("not an AWS credentials file") from None
    for section in config.sections():
        key_id = config.get(section, "aws_access_key_id", fallback="").strip()
        secret = config.get(section, "aws_secret_access_key", fallback="").strip()
        if key_id and secret:
            if not _AWS_KEY_ID.match(key_id) or len(secret) != 40:
                raise ValueError("the keys do not have the shape of AWS access keys")
            return Canary(key_id, secret)
    raise ValueError("no aws_access_key_id and aws_secret_access_key pair found")


def _read(path: Path) -> str | None:
    """Text of a config file honeyjar would scan anyway; None if missing."""
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def _sections(text: str | None) -> set[str]:
    found = set()
    for line in (text or "").splitlines():
        match = _HEADER.match(line)
        if match:
            found.add(match.group(1).removeprefix("profile ").strip())
    return found


def _aws(home: Path, key: bytes, canary: Canary | None) -> PlannedDecoy | str:
    path = home / ".aws/credentials"
    if path.is_symlink() or (home / ".aws").is_symlink():
        return "aws: ~/.aws/credentials is a symlink; skipped"
    text = _read(path)
    taken = _sections(text) | _sections(_read(home / ".aws/config"))
    profile = next((p for p in AWS_PROFILES if p not in taken), None)
    if profile is None:
        return "aws: every decoy profile name is already in use; skipped"
    if canary is None:
        key_id, secret = tokens.aws_key_pair(key)
        kind, reason = "aws-profile", "AWS keys are the first thing credential stealers try"
        note = "Not watched (the AWS CLI reads this file); bait only."
    else:
        key_id, secret = canary.access_key_id, canary.secret_access_key
        kind, reason = "canary-aws", "canarytokens.org emails you when these keys are used"
        note = "Not watched locally; canarytokens.org alerts when the keys are used."
    block = f"[{profile}]\naws_access_key_id = {key_id}\naws_secret_access_key = {secret}\n"
    return PlannedDecoy(
        id=f"{kind}:{profile}", kind=kind, path=path, whole_file=False,
        change=f"add profile [{profile}]" + (" (creates the file)" if text is None else ""),
        reason=reason, detail=profile, content=block.encode(), values=(key_id, secret),
        creates=text is None, note=note,
    )  # fmt: skip


def _npm(home: Path, key: bytes) -> PlannedDecoy | str:
    path = home / ".npmrc"
    if path.is_symlink():
        return "npm: ~/.npmrc is a symlink; skipped"
    text = _read(path) or ""
    choice = next(((s, h) for s, h in NPM_SCOPES if s not in text and h not in text), None)
    if choice is None:
        return "npm: every decoy scope is already in ~/.npmrc; skipped"
    scope, host = choice
    token = tokens.npm_token(key)
    block = f"@{scope}:registry=https://{host}/\n//{host}/:_authToken={token}\n"
    return PlannedDecoy(
        id=f"npm-scope:@{scope}", kind="npm-scope", path=path, whole_file=False,
        change=f"add registry and token for the unused scope @{scope}"
        + (" (creates the file)" if not path.exists() else ""),
        reason="npm tokens let a worm publish poisoned versions of your packages",
        detail=f"@{scope} {host}", content=block.encode(), values=(token,),
        creates=not path.exists(),
        note=f"Not watched (npm reads this file); bait only. Packages in @{scope} would "
        f"install from https://{host}/, which does not exist.",
    )  # fmt: skip


def _token_file(home: Path, key: bytes) -> PlannedDecoy | str:
    tool = next((t for t in TOOLS if not (home / ".config" / t).exists()), None)
    if tool is None:
        return "token-file: every decoy tool folder already exists; skipped"
    path = home / ".config" / tool / "token"
    token = tokens.github_token(key)
    return PlannedDecoy(
        id=f"token-file:~/.config/{tool}/token", kind="token-file", path=path,
        whole_file=True, change="create a GitHub-token file", detail=tool,
        reason="harvesters grep config folders for ghp_ tokens",
        content=f"{token}\n".encode(), values=(token,), creates=True,
        note="Watched. No real tool uses this folder.",
    )  # fmt: skip


def _dotenv(home: Path, key: bytes) -> PlannedDecoy | str:
    base = next((home / d for d in PROJECT_DIRS if (home / d).is_dir()), home)
    if base.is_symlink():
        return f"dotenv: ~/{base.name} is a symlink; skipped"
    name = next((n for n in PROJECT_NAMES if not (base / n).exists()), None)
    if name is None:
        return "dotenv: every decoy project folder already exists; skipped"
    path = base / name / ".env"
    key_id, secret = tokens.aws_key_pair(key)
    db_password, stripe = tokens.password(key), tokens.stripe_key(key)
    content = (
        "# billing service (legacy) - production\n"
        f"DATABASE_URL=postgres://billing:{db_password}@db.billing.internal:5432/billing\n"
        f"STRIPE_SECRET_KEY={stripe}\n"
        f"AWS_ACCESS_KEY_ID={key_id}\n"
        f"AWS_SECRET_ACCESS_KEY={secret}\n"
    )
    shown = path.relative_to(home).as_posix()
    return PlannedDecoy(
        id=f"dotenv:~/{shown}", kind="dotenv", path=path, whole_file=True,
        change="create a production .env in a new project folder", detail=name,
        reason="harvesters search home folders for .env files",
        content=content.encode(), values=(db_password, stripe, key_id, secret), creates=True,
        note="Watched. Tools that search parent folders for .env never look in a sibling folder.",
    )  # fmt: skip


def plan_decoys(
    home: Path,
    key: bytes,
    planted_kinds: set[str],
    *,
    kinds: Sequence[str] = KINDS,
    canary: Canary | None = None,
) -> tuple[list[PlannedDecoy], list[str]]:
    """Decoys to plant, and notes on the ones left out.

    With ``canary``, only the canarytokens.org AWS keys are planted.
    """
    builders: dict[str, Callable[[], PlannedDecoy | str]] = {
        "aws": lambda: _aws(home, key, None),
        "npm": lambda: _npm(home, key),
        "token-file": lambda: _token_file(home, key),
        "dotenv": lambda: _dotenv(home, key),
    }
    planned: list[PlannedDecoy] = []
    notes: list[str] = []
    selected: list[tuple[str, Callable[[], PlannedDecoy | str]]]
    if canary is not None:
        selected = [("canary-aws", lambda: _aws(home, key, canary))]
    else:
        unknown = sorted(set(kinds) - set(KINDS))
        if unknown:
            raise ValueError(f"unknown decoy kind: {', '.join(unknown)} (use {', '.join(KINDS)})")
        selected = [(k, builders[k]) for k in KINDS if k in kinds]
    for kind, build in selected:
        planted_as = {"aws": "aws-profile", "npm": "npm-scope"}.get(kind, kind)
        if planted_as in planted_kinds:
            notes.append(f"{kind}: already planted")
            continue
        result = build()
        if isinstance(result, str):
            notes.append(result)
        else:
            planned.append(result)
    return planned, notes


# --- removal when the file changed since planting -------------------------------


def strip_aws_profile(text: str, profile: str, is_decoy: Callable[[str], bool]) -> str | None:
    """``text`` without the decoy ``[profile]`` section, or None if it is not there."""
    lines = text.splitlines(keepends=True)
    start = next((i for i, ln in enumerate(lines) if (m := _HEADER.match(ln))
                  and m.group(1) == profile), None)  # fmt: skip
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if _HEADER.match(lines[i])), len(lines))
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1  # blank lines after the section belong to what follows
    values = [ln.split("=", 1)[1].strip() for ln in lines[start:end] if "=" in ln]
    if not values or not all(is_decoy(v) for v in values):
        return None
    if start > 0 and not lines[start - 1].strip():
        start -= 1  # the blank line planted before the section
    return "".join(lines[:start] + lines[end:])


def strip_npm_scope(text: str, detail: str, is_decoy: Callable[[str], bool]) -> str | None:
    """``text`` without the decoy scope's registry and token lines, or None."""
    scope, host = detail.split()
    lines = text.splitlines(keepends=True)
    registry = [i for i, ln in enumerate(lines) if ln.strip().startswith(f"{scope}:registry=")]
    token = [i for i, ln in enumerate(lines)
             if ln.strip().startswith(f"//{host}/:_authToken=")
             and is_decoy(ln.split("=", 1)[1].strip())]  # fmt: skip
    if not token:
        return None
    drop = set(registry + token)
    first = min(drop)
    if first > 0 and not lines[first - 1].strip():
        drop.add(first - 1)
    return "".join(ln for i, ln in enumerate(lines) if i not in drop)
