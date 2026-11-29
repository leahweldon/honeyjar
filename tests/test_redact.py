from __future__ import annotations

import dataclasses

import pytest

from honeyjar.redact import (
    FINGERPRINT_HEX_CHARS,
    MAX_PREVIEW_CHARS,
    RedactedSecret,
    fingerprint,
    preview,
    preview_length,
    redact,
    scrub,
)

SECRET = "FAKE-npm-token-honeyjar-fixture-0001"


@pytest.mark.parametrize(
    ("secret", "expected"),
    [
        ("a", 0),
        ("abc", 0),
        ("abcd", 1),
        ("abcdefgh", 2),
        ("abcdefghijkl", 3),
        ("a" * 16, 4),
        ("a" * 200, 4),
    ],
)
def test_preview_length_is_capped_and_proportional(secret: str, expected: int) -> None:
    assert preview_length(secret) == expected


def test_preview_never_exceeds_max_chars() -> None:
    shown = preview(SECRET).removesuffix("…")
    assert shown == SECRET[:MAX_PREVIEW_CHARS]
    assert preview(SECRET).endswith("…")


def test_short_secret_preview_reveals_nothing() -> None:
    assert preview("pw1") == "…"


def test_fingerprint_is_stable_and_truncated() -> None:
    fp = fingerprint(SECRET)
    assert fp == fingerprint(SECRET)
    algo, digest = fp.split(":")
    assert algo == "sha256"
    assert len(digest) == FINGERPRINT_HEX_CHARS
    int(digest, 16)


def test_fingerprint_distinguishes_secrets() -> None:
    assert fingerprint(SECRET) != fingerprint(SECRET + "x")


def test_keyed_fingerprint_differs_from_unkeyed() -> None:
    keyed = fingerprint(SECRET, key=b"local-install-key")
    assert keyed.startswith("hmac-sha256:")
    assert keyed.split(":")[1] != fingerprint(SECRET).split(":")[1]
    assert keyed != fingerprint(SECRET, key=b"other-key")


def test_redact_keeps_no_secret_material() -> None:
    result = redact(SECRET, kind="npm token", location="~/.npmrc:1")
    for value in (str(result), repr(result), *dataclasses.astuple(result)):
        assert SECRET not in value
        assert SECRET[: MAX_PREVIEW_CHARS + 1] not in value
    assert result == RedactedSecret(
        kind="npm token",
        location="~/.npmrc:1",
        preview="FAKE…",
        fingerprint=fingerprint(SECRET),
    )


def test_redacted_secret_str_format() -> None:
    result = redact(SECRET, kind="npm token", location="~/.npmrc:1")
    assert str(result) == f"npm token at ~/.npmrc:1: FAKE… ({fingerprint(SECRET)})"


def test_redacted_secret_is_immutable() -> None:
    result = redact(SECRET, kind="npm token", location="~/.npmrc")
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.preview = SECRET  # type: ignore[misc]


def test_redact_rejects_empty_secret() -> None:
    with pytest.raises(ValueError, match="empty"):
        redact("", kind="x", location="y")


def test_scrub_replaces_all_occurrences() -> None:
    text = f"token={SECRET}\nagain: {SECRET}"
    out = scrub(text, [SECRET])
    assert SECRET not in out
    assert out.count("[REDACTED FAKE…") == 2


def test_scrub_replaces_longest_secret_first() -> None:
    short = "FAKE-aws-key-fixture"
    long = short + "-secret-part"
    out = scrub(f"a={long} b={short}", [short, long])
    assert short not in out
    assert fingerprint(long) in out
    assert fingerprint(short) in out


def test_scrub_ignores_empty_and_absent_secrets() -> None:
    assert scrub("nothing here", ["", "FAKE-absent-value"]) == "nothing here"
