from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

import pytest

from honeyjar.detectors.base import ScanContext
from honeyjar.detectors.docker import DockerDetector
from honeyjar.detectors.kube import KubeDetector
from honeyjar.detectors.ssh import Protection, SshDetector, protection
from honeyjar.redact import fingerprint
from tests.helpers import pem, run, summary, write_files


def _openssh_body(cipher: bytes) -> str:
    blob = b"openssh-key-v1\x00" + struct.pack(">I", len(cipher)) + cipher + b"\x00" * 16
    return base64.b64encode(blob).decode()


def test_docker_auths(tmp_path: Path) -> None:
    auth = base64.b64encode(b"bob:FAKE-docker-0001").decode()
    config = {
        "auths": {
            "ghcr.io": {"auth": auth},
            "raw.example.com": {"auth": "FAKE-not-base64!"},
            "nopass.example.com": {"auth": base64.b64encode(b"justuser").decode()},
            "id.example.com": {"identitytoken": "FAKE-docker-0002"},
            "helper.example.com": {},
        },
        "credsStore": "osxkeychain",
    }
    report = run(DockerDetector(), tmp_path, {".docker/config.json": json.dumps(config, indent=2)})
    assert summary(report) == [
        ("docker registry credential", "critical", 4),
        ("docker registry credential", "critical", 7),
        ("docker registry credential", "critical", 10),
        ("docker identity token", "critical", 13),
    ]
    assert report.findings[0].fingerprint == fingerprint("FAKE-docker-0001")
    assert report.findings[1].fingerprint == fingerprint("FAKE-not-base64!")
    assert "credential helper" in report.notes[0].message


def test_kubeconfig(tmp_path: Path) -> None:
    text = (
        "apiVersion: v1\n"
        "users:\n"
        "  - name: admin\n"
        "    user:\n"
        "      token: FAKE-kube-0001\n"
        "      client-key-data: FAKE-kube-0002\n"
        "  - name: oidc\n"
        "    user:\n"
        "      auth-provider:\n"
        "        config:\n"
        "          refresh-token: FAKE-kube-0003\n"
        "          id-token: FAKE-kube-0004\n"
        "  - name: eks\n"
        "    user:\n"
        "      exec:\n"
        "        command: aws\n"
        "  - not-a-mapping\n"
    )
    report = run(KubeDetector(), tmp_path, {".kube/config": text})
    assert summary(report) == [
        ("kubernetes token", "critical", 5),
        ("kubernetes client key", "critical", 6),
        ("kubernetes refresh token", "critical", 11),
        ("kubernetes token", "high", 12),
    ]
    assert report.findings[0].reason == "cluster credential for user admin"
    assert "eks" in report.notes[0].message


def test_kubeconfig_without_users(tmp_path: Path) -> None:
    report = run(KubeDetector(), tmp_path, {".kube/config": "apiVersion: v1\nusers: null\n"})
    assert report.findings == []


@pytest.mark.parametrize(
    ("label", "headers", "body", "expected"),
    [
        ("OPENSSH ", [], _openssh_body(b"none"), Protection.NONE),
        ("OPENSSH ", [], _openssh_body(b"aes256-ctr"), Protection.ENCRYPTED),
        ("OPENSSH ", [], _openssh_body(b""), Protection.UNKNOWN),
        ("OPENSSH ", [], "FAKE-not-base64", Protection.UNKNOWN),
        ("OPENSSH ", [], base64.b64encode(b"other-format").decode(), Protection.UNKNOWN),
        ("OPENSSH ", [], base64.b64encode(b"openssh-key-v1\x00\x00").decode(), Protection.UNKNOWN),
        ("RSA ", [], "FAKE-body", Protection.NONE),
        ("RSA ", ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00"], "x", Protection.ENCRYPTED),
        ("ENCRYPTED ", [], "x", Protection.ENCRYPTED),
        ("", [], "x", Protection.NONE),
    ],
)
def test_protection(label: str, headers: list[str], body: str, expected: Protection) -> None:
    assert protection(label, headers, body) is expected


def test_ssh_keys_in_ssh_dir(tmp_path: Path) -> None:
    encrypted = _openssh_body(b"aes256-ctr")
    report = run(
        SshDetector(),
        tmp_path,
        {
            ".ssh/id_ed25519": pem("OPENSSH ", _openssh_body(b"none")),
            ".ssh/id_encrypted": pem("OPENSSH ", encrypted),
            ".ssh/id_rsa_legacy": pem(
                "RSA ", "FAKE-rsa-body", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\n"
            ),
            ".ssh/id_ed25519.pub": "ssh-ed25519 AAAA fake@example.com\n",
            ".ssh/known_hosts": "github.com ssh-ed25519 AAAA\n",
            ".ssh/notes.txt": "nothing here\n",
            ".ssh/empty_key": pem("OPENSSH ", ""),
        },
    )
    assert summary(report) == [
        ("ssh private key", "high", 1),
        ("ssh private key", "low", 1),
        ("ssh private key", "low", 1),
    ]
    assert report.findings[1].fingerprint == fingerprint(encrypted)
    assert report.files == 5


def test_ssh_identity_files_from_config(tmp_path: Path) -> None:
    home = write_files(
        tmp_path / "home",
        {
            ".ssh/config": (
                "Host a\n  IdentityFile ~/keys/deploy\n"
                "Host b\n  IdentityFile=%d/keys/other\n"
                'Host c\n  IdentityFile "~/.ssh/id_ed25519"\n'
                "Host d\n  IdentityFile %h/key\n"
                "Host e\n  IdentityFile relative/key\n"
                "Host f\n  IdentityFile /etc/ssh/ssh_host_key\n"
                "Host g\n  IdentityFile ~/../outside/key\n"
            ),
            ".ssh/id_ed25519": pem("OPENSSH ", _openssh_body(b"none")),
            "keys/deploy": pem("", "FAKE-pkcs8-body-0001"),
            "keys/other": pem("EC ", "FAKE-ec-body-0002"),
        },
    )
    write_files(tmp_path / "outside", {"key": pem("", "FAKE-outside-0003")})
    report = SshDetector().scan(ScanContext.create(home))
    fingerprints = {f.fingerprint for f in report.findings}
    assert fingerprint("FAKE-pkcs8-body-0001") in fingerprints
    assert fingerprint("FAKE-ec-body-0002") in fingerprints
    assert fingerprint("FAKE-outside-0003") not in fingerprints
    assert len(report.findings) == 3


def test_ssh_without_ssh_dir(tmp_path: Path) -> None:
    report = run(SshDetector(), tmp_path, {"unrelated": "x"})
    assert report.findings == []


def test_ssh_config_symlinked_outside_home_is_ignored(tmp_path: Path) -> None:
    outside = write_files(
        tmp_path / "outside",
        {"config": "IdentityFile ~/keys/k\n", "keys/k": pem("", "FAKE-outside-0004")},
    )
    home = write_files(tmp_path / "home", {"keys/k": pem("", "FAKE-inside-0005")})
    (home / ".ssh").mkdir()
    (home / ".ssh/config").symlink_to(outside / "config")
    report = SshDetector().scan(ScanContext.create(home))
    assert report.findings == []


def test_docker_without_helper_or_auths(tmp_path: Path) -> None:
    report = run(DockerDetector(), tmp_path, {".docker/config.json": '{"auths": {}}'})
    assert (report.findings, report.notes) == ([], [])
