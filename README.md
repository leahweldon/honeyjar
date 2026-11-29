# honeyjar

A local-first CLI that finds plaintext credentials on a developer machine in
the places supply-chain malware looks for them, helps you lock them down, and
plants decoys that warn you when something goes looking.

> **Status:** early development. The commands exist but do nothing yet.

## What it will do

| Command             | Purpose                                                                                                         |
| ------------------- | --------------------------------------------------------------------------------------------------------------- |
| `honeyjar scan`     | Find plaintext secrets in npm/PyPI configs, GitHub CLI, git credentials, cloud CLIs, Docker, kube, SSH keys, `.env` files, shell history and AI tool configs. |
| `honeyjar harden`   | Move secrets into the OS keychain and apply safer package-manager settings.                                     |
| `honeyjar tripwire` | Plant decoy credentials that raise a local alert when read.                                                     |
| `honeyjar report`   | Score the machine's credential hygiene.                                                                         |

Every command takes `--home <path>` (or `HONEYJAR_HOME`) to work on a
directory other than your real home.

## Promises

- **Nothing leaves your machine.** honeyjar makes no network calls. See [SECURITY.md](SECURITY.md).
- **Secrets are never shown in full.** Output shows the type, location, at most
  the first 4 characters, and a fingerprint.

See [THREAT_MODEL.md](THREAT_MODEL.md) for what honeyjar does and does not protect against.

## Plan

1. **Foundations:** CLI skeleton, fixtures, redaction, CI, docs.
2. **Scan:** detectors for each credential location, redacted findings.
3. **Report:** scoring and human/JSON output.
4. **Harden:** keychain migration and package-manager settings, with dry-run and undo.
5. **Tripwire:** decoy credentials with local read alerts.

## Development

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pre-commit install
uv run honeyjar --help
uv run honeyjar scan --home tests/fixtures/fake_home
uv run pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
