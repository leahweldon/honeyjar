"""Redaction of secret values.

A secret value must never be printed, logged or written to a report in full.
Everything user-facing goes through :func:`redact`, which keeps only the
secret's type, its location, a short prefix and a fingerprint.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass

MAX_PREVIEW_CHARS = 4
FINGERPRINT_HEX_CHARS = 12
_FINGERPRINT_DOMAIN = b"honeyjar-fingerprint-v1:"
_ELLIPSIS = "…"


@dataclass(frozen=True, slots=True)
class RedactedSecret:
    """A safe-to-display description of a secret. Holds no secret material."""

    kind: str
    location: str
    preview: str
    fingerprint: str

    def __str__(self) -> str:
        return f"{self.kind} at {self.location}: {self.preview} ({self.fingerprint})"


def preview_length(secret: str) -> int:
    """Number of leading characters that may be shown.

    At most ``MAX_PREVIEW_CHARS``, and never more than a quarter of the
    secret, so short values reveal little or nothing.
    """
    return min(MAX_PREVIEW_CHARS, len(secret) // 4)


def preview(secret: str) -> str:
    """Leading characters of ``secret`` followed by an ellipsis."""
    return secret[: preview_length(secret)] + _ELLIPSIS


def fingerprint(secret: str, key: bytes | None = None) -> str:
    """Stable, truncated hash for correlating a secret across files and runs.

    With ``key`` an HMAC is used, so fingerprints cannot be checked against
    guessed values without that key.
    """
    data = secret.encode("utf-8")
    if key is None:
        digest = hashlib.sha256(_FINGERPRINT_DOMAIN + data).hexdigest()
        algo = "sha256"
    else:
        digest = hmac.new(key, _FINGERPRINT_DOMAIN + data, hashlib.sha256).hexdigest()
        algo = "hmac-sha256"
    return f"{algo}:{digest[:FINGERPRINT_HEX_CHARS]}"


def redact(secret: str, *, kind: str, location: str, key: bytes | None = None) -> RedactedSecret:
    """Build a :class:`RedactedSecret`. The raw value is not retained."""
    if not secret:
        raise ValueError("cannot redact an empty secret")
    return RedactedSecret(
        kind=kind,
        location=location,
        preview=preview(secret),
        fingerprint=fingerprint(secret, key),
    )


def scrub(text: str, secrets: Iterable[str], *, key: bytes | None = None) -> str:
    """Replace every occurrence of each secret in ``text`` with a placeholder.

    Use on any free-form text (error messages, file excerpts) that might
    contain a known secret before it is displayed.
    """
    # Longest first so a secret that contains another is replaced whole.
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        placeholder = f"[REDACTED {preview(secret)} {fingerprint(secret, key)}]"
        text = text.replace(secret, placeholder)
    return text
