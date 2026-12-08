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
- **Secrets travel on stdin only.** `honeyjar vault store` reads from a
  hidden prompt or stdin, never from arguments, and hands the value to
  `/usr/bin/security` or `secret-tool` on stdin. `honeyjar exec` puts secrets
  only into the environment of the command it runs, and prints and writes
  nothing.
- **No changes without consent.** `harden` is a dry run unless you pass
  `--apply`, then it asks before each change, and every change can be undone
  with `honeyjar undo`. See [docs/hardening.md](docs/hardening.md).

- **Decoys hold no real secrets.** `tripwire plant` generates decoy values at
  run time and writes them only into the decoy files. The registry and the
  alert log under `~/.honeyjar/tripwire/` (mode 0600) hold IDs, paths and
  keyed fingerprints, never values. A canarytokens.org key you plant is
  treated the same way. `tripwire test` runs a child process that only reads
  the decoys and prints counts; it has no network code and writes nothing.

- **The root side of live monitoring stays minimal.** `tripwire monitor`
  (macOS) never runs `sudo` or `launchctl`; it prints the steps and you run
  them. As root, only Apple's `/usr/bin/eslogger` and one filter file run.
  The filter is a single standard-library Python file, root-owned (0644),
  run by Apple's `/usr/bin/python3` with `-I -S -B`. It reads only the
  root-only FIFO eslogger writes to and a root-only (0600) list of decoy
  paths, refuses either if it is a symlink, not owned by root or writable by
  others, never opens a decoy or any other file an event names, and does
  not parse events: it keeps a line only if the line contains a decoy path.
  It writes only into its own root-owned folder, to a log owned by you
  (0600). The system-wide event stream goes through the FIFO, not a file. Full Disk
  Access is granted to `/usr/bin/eslogger` alone, not to Python, a shell
  or honeyjar. Tests check that the filter opens no decoy, imports only the
  standard library and parses as Python 3.9.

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

## Keychain items and access control

honeyjar keeps two kinds of keychain items: vault secrets (service
`honeyjar`) and backup run keys (service `honeyjar-backup`). Backups can
contain secrets that `harden` moved into the vault, so both get the same
protection.

**macOS.** Items are created with `security add-generic-password -T ""`.
By default the program that creates an item is trusted to read it; for these
items that would be `/usr/bin/security`, which any process can run. With
`-T ""` no application is on the item's access list, so every read,
including `security find-generic-password -w` from malware and honeyjar's own
reads, makes macOS ask you first. Limits:

- **Always Allow.** Choosing it in the dialog adds that program to the
  item's access list, and its later reads are silent. When the dialog comes
  from `security`, Always Allow lets every process that runs `security` read
  the item. Choose **Allow** (once) instead.
- **Prompt fatigue.** honeyjar asks at expected moments: `vault store` and
  `harden --apply` read each item back once to verify it, and `exec` and
  `undo` read what they need. An unexpected dialog naming `security` or an
  unknown program is a warning sign: choose **Deny**.
- **No GUI.** Over SSH or in CI there is no one to answer the dialog: the
  read fails or waits until honeyjar's 30-second timeout ("a keychain
  confirmation dialog may be waiting"). honeyjar's CI checks this with a
  temporary keychain; it is not tested on a desktop session.
- **git's own helper.** `migrate:git-credentials` stores credentials with
  `git-credential-osxkeychain`, which trusts itself, so `git credential fill`
  returns them without a prompt. They are off disk, not protected like vault
  items.

**Linux.** The Secret Service (GNOME Keyring, KWallet) has no per-application
access control. While your keyring is unlocked, any process running as you
can read every item, for example with `secret-tool lookup`. The vault still
keeps secrets out of files that malware harvests, but against code running
as you it does not stop a targeted read.

**Live monitoring (macOS).** What the root side can and cannot do is
listed above. Two caveats: the staged copies in
`~/.honeyjar/tripwire/monitor/` belong to you until the printed `sudo
install` commands copy them, so code running as you could change them
first (compare the SHA-256 that `monitor install` prints; `monitor status`
compares the installed files with what honeyjar would install). And the
filter trusts eslogger's output only to the extent of copying matching
lines to you: the parsing that follows runs unprivileged. See
[docs/tripwire.md](docs/tripwire.md#macos-tripwire-monitor-endpoint-security-live).

**exec.** The command run by `honeyjar exec`, and everything it starts
(install scripts, plugins, subprocesses), sees the variable. Other processes
running as you can often read a process's environment too (for example
`/proc/<pid>/environ` on Linux). Use `exec` for specific commands such as
`npm publish`, not for `npm install` or a whole shell session.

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
