# Security policy

## No network, no upload

honeyjar handles the most sensitive files on your machine, so it makes these
promises:

- **No network calls.** The tool does not open connections, send telemetry,
  check for updates or upload findings. A test enforces that the package
  imports no networking modules. If a networked feature is ever added it will
  be opt-in, off by default, and documented here before release.
- **No secret values in output.** Findings show the secret type, its location,
  at most the first 4 characters, and a truncated hash fingerprint. This
  applies to terminal output, reports, logs and error messages.
- **No local paths in output.** Paths are shown relative to the scanned home
  (`~/.npmrc`); your own home directory appears as `~` or `$HOME`, never as
  `/Users/<name>` or `/home/<name>`, so pasted output does not reveal your
  username.
- **No copies.** honeyjar does not write secret values anywhere new, except
  into the OS keychain when you ask `harden` to move them there. Snapshots
  (`scan --save`) and reports (`report --html`) hold only redacted metadata
  and are written with owner-only permissions.

A breach of any of these promises is a security bug.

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
