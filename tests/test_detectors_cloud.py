from __future__ import annotations

import json
from pathlib import Path

from honeyjar.detectors.aws import AwsDetector
from honeyjar.detectors.azure import AzureDetector
from honeyjar.detectors.gcloud import GcloudDetector
from honeyjar.redact import fingerprint
from tests.helpers import pem, run, summary


def test_aws_credentials_and_config(tmp_path: Path) -> None:
    report = run(
        AwsDetector(),
        tmp_path,
        {
            ".aws/credentials": (
                "[default]\naws_access_key_id = FAKE-ID-0001\n"
                "aws_secret_access_key = FAKE-aws-0002\n\n"
                "[temp]\naws_access_key_id = FAKE-ID-0003\n"
                "aws_secret_access_key = FAKE-aws-0004\naws_session_token = FAKE-aws-0005\n\n"
                "[blank]\naws_secret_access_key =\n"
            ),
            ".aws/config": (
                "[profile sso]\ncredential_process = /usr/bin/helper\n\n"
                "[profile inline]\naws_secret_access_key = FAKE-aws-0006\n"
            ),
        },
    )
    assert summary(report) == [
        ("aws secret access key", "critical", 3),
        ("aws secret access key", "high", 7),
        ("aws session token", "high", 8),
        ("aws secret access key", "critical", 5),
    ]
    assert fingerprint("FAKE-ID-0001") not in {f.fingerprint for f in report.findings}
    [note] = report.notes
    assert "credential_process" in note.message
    assert note.line == 2


def test_aws_sso_cache(tmp_path: Path) -> None:
    report = run(
        AwsDetector(),
        tmp_path,
        {
            ".aws/sso/cache/abc.json": json.dumps(
                {"accessToken": "FAKE-sso-0001", "refreshToken": "FAKE-sso-0002"}
            ),
            ".aws/sso/cache/empty.json": "{}",
        },
    )
    assert summary(report) == [
        ("aws sso access token", "high", 1),
        ("aws sso refresh token", "critical", 1),
    ]


def test_gcloud_authorized_user_and_service_account(tmp_path: Path) -> None:
    key = pem("", "FAKE-gcp-key-0003")
    report = run(
        GcloudDetector(),
        tmp_path,
        {
            ".config/gcloud/application_default_credentials.json": json.dumps(
                {
                    "type": "authorized_user",
                    "client_secret": "FAKE-gcp-0001",
                    "refresh_token": "FAKE-gcp-0002",
                },
                indent=2,
            ),
            ".config/gcloud/legacy_credentials/a@example.com/adc.json": json.dumps(
                {"type": "service_account", "private_key": key}, indent=2
            ),
            ".config/gcloud/legacy_credentials/b@example.com/adc.json": json.dumps(
                {"type": "external_account"}
            ),
        },
    )
    assert summary(report) == [
        ("gcloud refresh token", "critical", 4),
        ("oauth client secret", "medium", 3),
        ("gcp service account key", "critical", 3),
    ]
    assert report.findings[2].fingerprint == fingerprint(key)


def test_azure_caches(tmp_path: Path) -> None:
    msal = {
        "AccessToken": {"a": {"secret": "FAKE-az-0001"}},
        "RefreshToken": {"r": {"secret": "FAKE-az-0002"}, "bad": "x"},
        "IdToken": {"i": {"secret": "FAKE-az-identity"}},
    }
    report = run(
        AzureDetector(),
        tmp_path,
        {
            ".azure/msal_token_cache.json": json.dumps(msal, indent=2),
            ".azure/accessTokens.json": json.dumps(
                [{"accessToken": "FAKE-az-0003", "refreshToken": "FAKE-az-0004"}], indent=2
            ),
            ".azure/service_principal_entries.json": json.dumps(
                [{"client_secret": "FAKE-az-0005"}, {"accessToken": "FAKE-az-0006"}, {}],
                indent=2,
            ),
        },
    )
    assert [(t, r) for t, r, _ in summary(report)] == [
        ("azure access token", "high"),
        ("azure refresh token", "critical"),
        ("azure access token", "high"),
        ("azure refresh token", "critical"),
        ("azure service principal secret", "critical"),
        ("azure service principal secret", "critical"),
    ]
    assert fingerprint("FAKE-az-identity") not in {f.fingerprint for f in report.findings}


def test_azure_unexpected_shape(tmp_path: Path) -> None:
    report = run(AzureDetector(), tmp_path, {".azure/accessTokens.json": '{"not": "a list"}'})
    assert report.findings == []
    assert report.issues == []


def test_gcloud_missing_fields(tmp_path: Path) -> None:
    report = run(
        GcloudDetector(),
        tmp_path,
        {
            ".config/gcloud/application_default_credentials.json": '{"type": "authorized_user"}',
            ".config/gcloud/legacy_credentials/a/adc.json": '{"type": "service_account"}',
        },
    )
    assert report.findings == []
