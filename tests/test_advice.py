from __future__ import annotations

import re

import pytest

from honeyjar.advice import ADVICE, FALLBACK, SOURCE_ADVICE, advice_for
from tests.conftest import load_manifest

# Every credential type a detector can report. Update when adding one.
KNOWN_TYPES = {
    "anthropic api key", "aws secret access key", "aws session token", "aws sso access token",
    "aws sso refresh token", "azure access token", "azure refresh token",
    "azure service principal secret", "bearer token", "cargo registry token",
    "database password", "docker identity token", "docker registry credential",
    "gcloud refresh token", "gcp service account key", "generic secret", "git credential",
    "github oauth token", "github token", "gitlab token", "huggingface token",
    "kubernetes client key", "kubernetes password", "kubernetes refresh token",
    "kubernetes token", "netrc password", "npm auth token", "npm basic auth", "npm password",
    "npm token", "oauth client secret", "openai api key", "package index password", "password",
    "pypi password", "pypi token", "rubygems api key", "slack token", "ssh private key",
    "stripe secret key", "url password",
}  # fmt: skip


@pytest.mark.parametrize("credential_type", sorted(KNOWN_TYPES))
def test_every_type_has_specific_advice(credential_type: str) -> None:
    assert advice_for(credential_type) != FALLBACK


def test_manifest_types_are_known() -> None:
    assert {s.type for s in load_manifest()} <= KNOWN_TYPES


def test_no_stale_advice() -> None:
    assert set(ADVICE) == KNOWN_TYPES


def test_unknown_type_falls_back() -> None:
    assert advice_for("something new") == FALLBACK


def test_advice_has_no_links() -> None:
    for text in [*ADVICE.values(), FALLBACK, *SOURCE_ADVICE.values()]:
        assert not re.search(r"https?://|www\.", text)
