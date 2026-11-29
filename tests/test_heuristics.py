from __future__ import annotations

import pytest

from honeyjar.heuristics import (
    EnvReference,
    SecretMatch,
    classify_name,
    classify_value,
    env_reference,
    is_placeholder,
    url_password,
)
from honeyjar.models import Risk


@pytest.mark.parametrize(
    ("value", "variable"),
    [
        ("${NPM_TOKEN}", "NPM_TOKEN"),
        ("$NPM_TOKEN", "NPM_TOKEN"),
        ("${env:GITHUB_TOKEN}", "GITHUB_TOKEN"),
        ("${TOKEN:-fallback}", "TOKEN"),
        ("%APPDATA_TOKEN%", "APPDATA_TOKEN"),
        ("{{ env.API_KEY }}", "API_KEY"),
        ("  ${X}  ", "X"),
        ("FAKE-literal-0001", None),
        ("prefix-${X}", None),
        ("$", None),
    ],
)
def test_env_reference(value: str, variable: str | None) -> None:
    assert env_reference(value) == variable


@pytest.mark.parametrize(
    "value",
    [
        "", "  ", "password", "changeme", "your-key-here", "your_token", "<token>",
        "{{secret}}", "[redacted]", "xxxxxxxx", "********", "sk-example-123", "'test'",
        "PASTE_YOUR_KEY_HERE",
    ],
)  # fmt: skip
def test_placeholders(value: str) -> None:
    assert is_placeholder(value)


@pytest.mark.parametrize("value", ["FAKE-env-db-password-0032", "hunter2", "a1"])
def test_not_placeholders(value: str) -> None:
    assert not is_placeholder(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("postgres://app:FAKE-pw-0001@db/app", ("FAKE-pw-0001", "postgres")),
        ("https://u:FAKE-pw-0002@pypi.example.com/simple", ("FAKE-pw-0002", "https")),
        ("https://u@host/path", None),
        ("https://host/path", None),
        ("not a url @ all", None),
        ("http://u:p@[::1/", None),
    ],
)
def test_url_password(value: str, expected: tuple[str, str] | None) -> None:
    assert url_password(value) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("GITHUB_TOKEN", ("github token", Risk.CRITICAL)),
        ("GITHUB_PERSONAL_ACCESS_TOKEN", ("github token", Risk.CRITICAL)),
        ("GH_TOKEN", ("github token", Risk.CRITICAL)),
        ("GITLAB_TOKEN", ("gitlab token", Risk.CRITICAL)),
        ("NPM_TOKEN", ("npm token", Risk.CRITICAL)),
        ("TWINE_PASSWORD", ("pypi token", Risk.CRITICAL)),
        ("CARGO_REGISTRY_TOKEN", ("cargo registry token", Risk.CRITICAL)),
        ("GEM_HOST_API_KEY", ("rubygems api key", Risk.CRITICAL)),
        ("AWS_SECRET_ACCESS_KEY", ("aws secret access key", Risk.CRITICAL)),
        ("AWS_SESSION_TOKEN", ("aws session token", Risk.HIGH)),
        ("OPENAI_API_KEY", ("openai api key", Risk.HIGH)),
        ("openai-api-key", ("openai api key", Risk.HIGH)),
        ("OPENAI_KEY", ("openai api key", Risk.HIGH)),
        ("ANTHROPIC_API_KEY", ("anthropic api key", Risk.HIGH)),
        ("STRIPE_SECRET_KEY", ("stripe secret key", Risk.HIGH)),
        ("SLACK_BOT_TOKEN", ("slack token", Risk.HIGH)),
        ("HF_TOKEN", ("huggingface token", Risk.HIGH)),
        ("DB_PASSWORD", ("password", Risk.MEDIUM)),
        ("password", ("password", Risk.MEDIUM)),
        ("JWT_SIGNING_SECRET", ("generic secret", Risk.MEDIUM)),
        ("primaryApiKey", ("generic secret", Risk.MEDIUM)),
        ("refreshToken", ("generic secret", Risk.MEDIUM)),
        ("ENCRYPTION_KEY", ("generic secret", Risk.MEDIUM)),
        ("AWS_ACCESS_KEY_ID", None),
        ("GITHUB_USERNAME", None),
        ("DATABASE_URL", None),
        ("STRIPE_PUBLISHABLE_KEY", None),
        ("NEXT_PUBLIC_API_KEY", None),
        ("TOKEN_TYPE", None),
        ("NODE_ENV", None),
        ("SORT_KEY", None),
        ("AUTHOR", None),
        ("PWD", None),
        ("OLDPWD", None),
        ("", None),
    ],
)
def test_classify_name(name: str, expected: tuple[str, Risk] | None) -> None:
    assert classify_name(name) == expected


def test_classify_value_url_beats_name() -> None:
    assert classify_value("DATABASE_URL", "postgres://u:FAKE-db-0001@h/db") == SecretMatch(
        "FAKE-db-0001", "database password", Risk.HIGH
    )
    assert classify_value(None, "https://u:FAKE-url-0002@h/") == SecretMatch(
        "FAKE-url-0002", "url password", Risk.HIGH
    )


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("NPM_TOKEN", "${NPM_TOKEN}", EnvReference("NPM_TOKEN")),
        ("DATABASE_URL", "postgres://u:${DB_PW}@h/db", EnvReference("DB_PW")),
        ("DATABASE_URL", "postgres://user:password@localhost/app", None),
        ("ANTHROPIC_API_KEY", "your-key-here", None),
        ("STRIPE_SECRET_KEY", "", None),
        ("NODE_ENV", "development", None),
        (None, "FAKE-unnamed-0003", None),
        (
            "NPM_TOKEN",
            " FAKE-npm-0004 ",
            SecretMatch("FAKE-npm-0004", "npm token", Risk.CRITICAL),
        ),
    ],
)
def test_classify_value(
    name: str | None, value: str, expected: SecretMatch | EnvReference | None
) -> None:
    assert classify_value(name, value) == expected
