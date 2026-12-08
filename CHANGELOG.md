# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-08

First public release. honeyjar runs on macOS and Linux with Python 3.12 or
3.13, and makes no network calls.

### Added

- **Foundations:** the `honeyjar` CLI with `--home` (or `HONEYJAR_HOME`) on
  every command, a fake home fixture whose secrets all start with `FAKE-`,
  redaction of every secret shown (at most 4 characters plus a fingerprint),
  CI on Ubuntu and macOS, and tests that fail on any network access.
- **Scan:** `honeyjar scan` finds plaintext credentials for npm/Yarn,
  PyPI/pip/uv, Cargo, RubyGems, the GitHub CLI, git, AWS, gcloud, Azure,
  Docker, Kubernetes and SSH, plus `.env` files, shell history, shell startup
  files and AI tool configs. Files are parsed in their own format. Findings
  have risk levels raised for group- or world-readable files, HMAC-SHA256
  fingerprints keyed per machine, `--json` output, and exit status 1 on any
  critical finding.
- **Report:** a deterministic 0–100 hygiene score with a letter grade,
  metadata-only snapshots (`scan --save`), before/after comparison, and
  terminal, Markdown and self-contained HTML output (no JavaScript, strict
  Content-Security-Policy, mode 0600).
- **Harden:** `honeyjar harden` builds a numbered dry-run plan and, with
  `--apply`, asks before each action: owner-only permissions for credential
  files and folders, install-script and release-cooldown settings for npm,
  pnpm, Yarn, Bun, pip and uv (checked against every installed version, the
  user-level uv cooldown opt-in), and removal of secrets from shell history.
  Content changes are backed up with AES-256-GCM under a key held only in
  the OS keychain, and `honeyjar undo` reverts a run.
- **Vault and exec:** `honeyjar vault` keeps named secrets in the macOS
  Keychain or the Linux Secret Service, created so that every read asks for
  confirmation on macOS. `honeyjar exec` passes them to one command's
  environment. Harden migrations move npm and PyPI tokens, git credentials
  and AI tool keys into the vault.
- **Tripwire:** `honeyjar tripwire` plants decoy credentials (an AWS profile,
  an npm scope token, a GitHub-token file and a `.env` file) that are
  provably fake, records alerts in an append-only log with desktop
  notifications, and offers live inotify alerts on Linux (`watch`, also as a
  systemd user service), access-time checks on macOS (`check`), your own
  canarytokens.org AWS key (`--canary-aws`), and `tripwire test`, a harmless
  simulated worm. `scan`, `harden` and `report` never open a decoy.
- **Live macOS monitoring:** `honeyjar tripwire monitor` raises alerts within
  about a second that name the reading process (path, pid, code-signing ID,
  parent), through Apple's `eslogger`. It installs as two minimal root
  launch daemons you start yourself from printed steps, plus a user agent.
  Benign readers are matched by Apple signing ID. `monitor status` explains
  launchd states and exit codes in plain words. Verified on macOS 26.6.2.
- Release workflow: TestPyPI, a smoke test, then PyPI, with trusted
  publishing and attestations.

[Unreleased]: https://github.com/leahweldon/honeyjar/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/leahweldon/honeyjar/releases/tag/v1.0.0
