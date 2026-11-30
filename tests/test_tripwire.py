"""honeyjar tripwire: planting, removing, detecting and alerting."""

from __future__ import annotations

import re

import pytest

from honeyjar.tripwire import tokens

KEY = b"k" * 32


# --- decoy values ---

SHAPES = {
    "github": (tokens.github_token, r"ghp_[A-Za-z0-9]{36}"),
    "npm": (tokens.npm_token, r"npm_[A-Za-z0-9]{36}"),
    "stripe": (tokens.stripe_key, r"sk_live_[A-Za-z0-9]{24}"),
    "password": (tokens.password, r"[A-Za-z0-9]{20}"),
}


@pytest.mark.parametrize("kind", SHAPES)
def test_decoy_values_look_real_but_carry_the_tag(kind: str) -> None:
    make, shape = SHAPES[kind]
    for _ in range(50):
        value = make(KEY)
        assert re.fullmatch(shape, value), value
        assert tokens.is_decoy_value(value, KEY)
        assert not tokens.is_decoy_value(value, b"another machine's key 0000000000")


def test_aws_decoys_have_aws_shapes() -> None:
    key_id, secret = tokens.aws_key_pair(KEY)
    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", key_id)
    assert re.fullmatch(r"[A-Za-z0-9/+]{40}", secret)
    assert tokens.is_decoy_value(key_id, KEY)
    assert tokens.is_decoy_value(secret, KEY)


@pytest.mark.parametrize("make", [tokens.github_token, tokens.npm_token])
def test_checksummed_decoys_fail_the_public_checksum(make: object) -> None:
    for _ in range(200):
        value = make(KEY)  # type: ignore[operator]
        assert not tokens.checksum_valid(value)


def test_checksum_check_accepts_a_correct_checksum() -> None:
    body = "ghp_" + "a" * 30
    for checksum in tokens.github_checksums(body):
        assert tokens.checksum_valid(body + checksum)


def test_real_looking_values_are_not_decoys() -> None:
    for value in ("FAKE-npm-token-honeyjar-0001", "ghp_" + "x" * 36, "AKIAIOSFODNN7EXAMPLE", ""):
        assert not tokens.is_decoy_value(value, KEY)
