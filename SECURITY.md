# Security policy

## No network, no upload

honeyjar handles the most sensitive files on your machine, so it makes these
promises:

- **No network calls.** The tool does not open connections, send telemetry,
  check for updates or upload findings. A test enforces that the package
  imports no networking modules. If a networked feature is ever added it will
  be opt-in, off by default, and documented here before release.
- **No secret values in output.** Findings show the secret type, its location,
  at most the first 4 characters, and a keyed fingerprint (see below). This
  applies to terminal output, JSON, snapshots, reports, logs and error messages.
- **No local paths in output.** Paths are shown relative to the scanned home
  (`~/.npmrc`); your own home directory appears as `~` or `$HOME`, never as
  `/Users/<name>` or `/home/<name>`, so pasted output does not reveal your
  username.
- **No plaintext copies.** honeyjar never writes a secret value anywhere new
  in plaintext. Before `harden --apply` changes a file that may contain
  secrets, it keeps an encrypted backup (AES-256-GCM). The backup key lives
  only in the OS keychain and is passed to the keychain tool on stdin, never
  as a command-line argument. Snapshots (`scan --save`) and reports
  (`report --html`) hold only redacted metadata. Everything is written with
  owner-only permissions.
- **No changes without consent.** `harden` is a dry run unless you pass
  `--apply`, then it asks before each change, and every change can be undone
  with `honeyjar undo`. See [docs/hardening.md](docs/hardening.md).

A breach of any of these promises is a security bug.

## Fingerprint key

A fingerprint lets you recognise the same secret in different files and
across scans without showing it. honeyjar computes it as HMAC-SHA256 of the
secret with a random 256-bit key, truncated to 12 hex characters and shown as
`hmac-sha256:…`.

- The key is created on first use at `~/.honeyjar/key` (or
  `<home>/.honeyjar/key` with `--home`), with mode 0600 in a 0700 folder.
  honeyjar refuses to use the folder or the key file if either is a symlink,
  and never prints or exports the key.
- Because of the key, a fingerprint in a shared report, snapshot or JSON file
  cannot be used to test guesses offline. Without a key, a short password's
  fingerprint could be confirmed by hashing candidate passwords.
- Fingerprints are stable on one machine and differ on every other machine.
- Keep the key as private as the credentials themselves. Anyone who can read it
  and a report can test guesses against that report's fingerprints, but anyone
  who can read your home directory can usually read the secrets directly.
- Deleting the key creates a new one on the next run. All fingerprints change,
  and snapshots made before and after cannot be compared (honeyjar detects this
  from the key ID stored in each snapshot). The key ID is itself an HMAC and
  reveals nothing about the key.
- Before keyed fingerprints, honeyjar used plain SHA-256 (`sha256:…`). Those
  snapshots (schema 1) are no longer read.

## Reporting a vulnerability

Please report privately using GitHub's
[private vulnerability reporting](https://github.com/leahweldon/honeyjar/security/advisories/new).
Do not open a public issue.

Include the honeyjar version, your OS, steps to reproduce, and the impact.
Never include real credentials; use values like those in
`tests/fixtures/fake_home`.

You should get an acknowledgement within 7 days. Fixes for confirmed issues
are released as soon as practical and credited in the advisory unless you
prefer otherwise.

## Supported versions

Only the latest release receives security fixes.
