"""Decoy token values: realistic shapes, provably not real credentials.

Every value is generated at run time and never written anywhere but the
decoy itself. Two checks tell decoys apart from real credentials:

- **A keyed tag.** Six characters of each value are an HMAC of the rest,
  keyed with this machine's fingerprint key, so honeyjar recognises its own
  decoys even without the registry, and a real token matches by chance with
  probability about 1 in 10^9.
- **A broken public checksum.** GitHub tokens (``ghp_``) end in a six
  character CRC32 checksum of the rest. Decoys are given a checksum that does
  not match, so they can never be a valid GitHub token. npm tokens
  (``npm_``) have the same shape and get the same treatment.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import string
import zlib

ALPHA32 = string.ascii_uppercase + "234567"  # base32: valid inside every format used here
BASE62 = string.ascii_letters + string.digits
BASE64 = BASE62 + "/+"
TAG_CHARS = 6
CHECKSUM_CHARS = 6
_DOMAIN = b"honeyjar-decoy-v1:"
# GitHub describes a base62-encoded CRC32; implementations differ in digit order.
_BASE62_ORDERS = (string.digits + string.ascii_uppercase + string.ascii_lowercase,
                  string.digits + string.ascii_lowercase + string.ascii_uppercase)  # fmt: skip


def _random(alphabet: str, length: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def tag(head: str, key: bytes) -> str:
    """Six base32 characters derived from ``head`` with the fingerprint key."""
    digest = hmac.new(key, _DOMAIN + head.encode(), hashlib.sha256).digest()
    return "".join(ALPHA32[b % 32] for b in digest[:TAG_CHARS])


def _tagged(prefix: str, alphabet: str, length: int, key: bytes) -> str:
    head = prefix + _random(alphabet, length - TAG_CHARS)
    return head + tag(head, key)


def is_decoy_value(value: str, key: bytes) -> bool:
    """Whether ``value`` carries this machine's decoy tag (at its end or before a checksum)."""
    value = value.strip()
    for end in (len(value), len(value) - CHECKSUM_CHARS):
        head = value[: end - TAG_CHARS]
        if len(head) >= 8 and hmac.compare_digest(value[end - TAG_CHARS : end], tag(head, key)):
            return True
    return False


def _base62(number: int, digits: str) -> str:
    out = ""
    while number:
        number, rem = divmod(number, 62)
        out = digits[rem] + out
    return out.rjust(CHECKSUM_CHARS, digits[0])


def github_checksums(body: str) -> set[str]:
    """Possible CRC32 checksums of a GitHub-style token body (prefix plus 30 characters)."""
    crc = zlib.crc32(body.encode())
    return {_base62(crc, digits) for digits in _BASE62_ORDERS}


def checksum_valid(token: str) -> bool:
    """True if a ``ghp_``/``npm_`` style token's last six characters are its CRC32."""
    body, checksum = token[:-CHECKSUM_CHARS], token[-CHECKSUM_CHARS:]
    return checksum in github_checksums(body)


def _checksummed(prefix: str, key: bytes) -> str:
    body = _tagged(prefix, BASE62, 30, key)
    valid = github_checksums(body)
    while True:
        checksum = _random(BASE62, CHECKSUM_CHARS)
        if checksum not in valid:
            return body + checksum


def github_token(key: bytes) -> str:
    """``ghp_`` + 36 characters, with a checksum that does not match."""
    return _checksummed("ghp_", key)


def npm_token(key: bytes) -> str:
    """``npm_`` + 36 characters, with a checksum that does not match."""
    return _checksummed("npm_", key)


def aws_key_pair(key: bytes) -> tuple[str, str]:
    """An ``AKIA`` access key ID (20 characters) and a 40-character secret key."""
    return _tagged("AKIA", ALPHA32, 16, key), _tagged("", BASE64, 40, key)


def stripe_key(key: bytes) -> str:
    return _tagged("sk_live_", BASE62, 24, key)


def password(key: bytes) -> str:
    return _tagged("", BASE62, 20, key)
