"""Rules for deciding whether a named value is a secret, a placeholder or a reference."""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from honeyjar.models import Risk


@dataclass(frozen=True, slots=True)
class SecretMatch:
    secret: str
    credential_type: str
    risk: Risk


@dataclass(frozen=True, slots=True)
class EnvReference:
    variable: str


_ENV_REF = re.compile(
    r"""^(?:
        \$\{(?:env:)?(?P<a>[A-Za-z_]\w*)(?::?[-=?+][^}]*)?\}   # ${VAR} ${env:VAR} ${VAR:-x}
      | \$(?P<b>[A-Za-z_]\w*)                                  # $VAR
      | %(?P<c>[A-Za-z_]\w*)%                                  # %VAR%
      | \{\{\s*env\.(?P<d>[A-Za-z_]\w*)\s*\}\}                 # {{ env.VAR }}
    )$""",
    re.VERBOSE,
)


def env_reference(value: str) -> str | None:
    """The variable name if ``value`` is only a reference to an environment variable."""
    match = _ENV_REF.match(value.strip())
    if match is None:
        return None
    return next(g for g in match.groups() if g)


_PLACEHOLDER_WORDS = {
    "password", "passwd", "secret", "token", "changeme", "change_me", "change-me",
    "example", "placeholder", "todo", "tbd", "null", "none", "nil", "true", "false",
    "dummy", "redacted", "replaceme", "replace_me", "replace-me", "test", "xxx",
}  # fmt: skip
_PLACEHOLDER_PREFIXES = ("your-", "your_", "your ", "<", "{{", "[", "insert", "enter-", "enter_")
_PLACEHOLDER_SUFFIXES = ("-here", "_here", " here", ">", "}}", "]")


def is_placeholder(value: str) -> bool:
    """True for empty values and obvious template text."""
    v = value.strip().strip("'\"").lower()
    if not v or v in _PLACEHOLDER_WORDS:
        return True
    if v.startswith(_PLACEHOLDER_PREFIXES) or v.endswith(_PLACEHOLDER_SUFFIXES):
        return True
    if "example" in v or "placeholder" in v:
        return True
    return len(set(v)) == 1


_DB_SCHEMES = {
    "postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv",
    "redis", "rediss", "amqp", "amqps", "mssql", "sqlserver", "clickhouse",
}  # fmt: skip


def url_password(value: str) -> tuple[str, str] | None:
    """``(password, scheme)`` if ``value`` is a URL with an embedded password."""
    v = value.strip()
    if "://" not in v or "@" not in v:
        return None
    try:
        parts = urlsplit(v)
        password = parts.password
    except ValueError:
        return None
    if not password or not parts.scheme:
        return None
    return password, parts.scheme.lower()


def _segments(name: str) -> list[str]:
    """``primaryApiKey`` / ``openai-api-key`` / ``NPM_TOKEN`` -> upper-case words."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return [s for s in re.split(r"[^A-Za-z0-9]+", spaced.upper()) if s]


_MARKERS = {
    "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "PWD", "PASS", "APIKEY",
    "CREDENTIAL", "CREDENTIALS", "AUTH", "PAT",
}  # fmt: skip
_KEY_PAIRS = {"API", "ACCESS", "PRIVATE", "SIGNING", "SECRET", "ENCRYPTION", "MASTER"}
_NOT_SECRET_SUFFIXES = {
    "ID", "IDS", "USER", "USERNAME", "NAME", "URL", "URI", "HOST", "PORT", "REGION",
    "ENABLED", "FILE", "PATH", "DIR", "TYPE", "EXPIRY", "EXPIRES", "TTL", "LENGTH",
    "HEADER", "PREFIX", "SCOPE", "SCOPES", "COMMAND", "HELPER",
}  # fmt: skip
_NOT_SECRET_WORDS = {"PUBLIC", "PUBLISHABLE"}

# (any of these segments, credential type, risk), checked in order.
_VENDORS: list[tuple[frozenset[str], str, Risk]] = [
    (frozenset({"GITHUB", "GH"}), "github token", Risk.CRITICAL),
    (frozenset({"GITLAB", "GLAB"}), "gitlab token", Risk.CRITICAL),
    (frozenset({"NPM"}), "npm token", Risk.CRITICAL),
    (frozenset({"PYPI", "TWINE"}), "pypi token", Risk.CRITICAL),
    (frozenset({"CARGO"}), "cargo registry token", Risk.CRITICAL),
    (frozenset({"RUBYGEMS", "GEM"}), "rubygems api key", Risk.CRITICAL),
    (frozenset({"OPENAI"}), "openai api key", Risk.HIGH),
    (frozenset({"ANTHROPIC", "CLAUDE"}), "anthropic api key", Risk.HIGH),
    (frozenset({"STRIPE"}), "stripe secret key", Risk.HIGH),
    (frozenset({"SLACK"}), "slack token", Risk.HIGH),
    (frozenset({"HUGGINGFACE", "HF"}), "huggingface token", Risk.HIGH),
]


def classify_name(name: str) -> tuple[str, Risk] | None:
    """Credential type and risk implied by a variable or key name, if it names a secret."""
    segs = _segments(name)
    if not segs or segs[-1] in _NOT_SECRET_SUFFIXES or _NOT_SECRET_WORDS & set(segs):
        return None
    if segs == ["PWD"] or segs == ["OLDPWD"]:
        return None
    joined = set(segs)
    has_key_pair = any(a in _KEY_PAIRS and b == "KEY" for a, b in itertools.pairwise(segs))
    marked = bool(_MARKERS & joined) or has_key_pair
    if "AWS" in joined and marked:
        if "SESSION" in joined:
            return "aws session token", Risk.HIGH
        return "aws secret access key", Risk.CRITICAL
    for vendor, credential_type, risk in _VENDORS:
        if vendor & joined and (marked or "KEY" in joined):
            return credential_type, risk
    if not marked:
        return None
    if joined & {"PASSWORD", "PASSWD", "PASSPHRASE", "PWD", "PASS"}:
        return "password", Risk.MEDIUM
    return "generic secret", Risk.MEDIUM


def classify_value(name: str | None, value: str) -> SecretMatch | EnvReference | None:
    """Decide what a ``name = value`` pair holds.

    URLs with embedded passwords are secrets whatever the name. Otherwise the
    name decides, and placeholders and env-var references are never secrets.
    """
    v = value.strip()
    if not v:
        return None
    ref = env_reference(v)
    if ref is not None:
        return EnvReference(ref)
    embedded = url_password(v)
    if embedded is not None:
        password, scheme = embedded
        ref = env_reference(password)
        if ref is not None:
            return EnvReference(ref)
        if is_placeholder(password):
            return None
        kind = "database password" if scheme in _DB_SCHEMES else "url password"
        return SecretMatch(password, kind, Risk.HIGH)
    if name is None or is_placeholder(v):
        return None
    classified = classify_name(name)
    if classified is None:
        return None
    return SecretMatch(v, *classified)
