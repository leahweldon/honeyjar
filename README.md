# honeyjar

[![CI](https://github.com/leahweldon/honeyjar/actions/workflows/ci.yml/badge.svg)](https://github.com/leahweldon/honeyjar/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/honeyjar)](https://pypi.org/project/honeyjar/)
[![Python](https://img.shields.io/pypi/pyversions/honeyjar)](https://pypi.org/project/honeyjar/)
[![License: MIT](https://img.shields.io/pypi/l/honeyjar)](https://github.com/leahweldon/honeyjar/blob/main/LICENSE)

**Find the plaintext credentials supply-chain malware looks for on your dev
machine, lock them down, and plant decoys that tell you when something goes
looking.** Local-first: no network calls, no telemetry, secrets never shown in
full.

<img alt="Terminal demo on a fake home: honeyjar scan finds 33 findings in 26 files (15 critical), honeyjar report scores it 12 of 100, grade F, honeyjar harden prints a dry-run plan, and honeyjar tripwire plants two decoys and passes its simulated-worm test with one alert per decoy." src="https://raw.githubusercontent.com/leahweldon/honeyjar/main/docs/images/demo.gif" width="800">

## Install

Requires Python 3.12 or later on macOS or Linux.

```sh
uv tool install honeyjar     # or: pipx install honeyjar
honeyjar --version
```

## Quickstart

```sh
honeyjar scan                      # what is exposed, and how badly (read-only)
honeyjar harden                    # the plan to fix it (dry run, changes nothing)
honeyjar harden --apply            # apply it, asking before each change; `honeyjar undo` reverts
honeyjar tripwire plant --apply    # plant decoy credentials
honeyjar tripwire test             # check that reading a decoy raises an alert
```

Every command takes `--home <dir>` to work on another folder. To try it
without touching your own home, clone the repo and point it at the fake home
in `tests/fixtures/fake_home`.

## Commands

| Command | What it does |
| --- | --- |
| [`scan`](#scan) | Finds plaintext secrets in package-manager, git, cloud, Docker, Kubernetes and SSH credentials, `.env` files, shell history and AI tool configs. |
| [`report`](#report) | Scores credential hygiene from 0 to 100 and compares snapshots. |
| [`harden`](#harden-and-undo) | Tightens permissions, package-manager settings and shell history; moves tokens into the OS keychain. |
| [`vault`, `exec`](#vault-and-exec) | Keeps secrets in the OS keychain and hands them to one command at a time. |
| [`tripwire`](#tripwire) | Plants decoy credentials and alerts when something reads them. |

Full output and every option: [docs/commands.md](https://github.com/leahweldon/honeyjar/blob/main/docs/commands.md).

### scan

```sh
honeyjar scan                       # table: source, risk, type, location, redacted secret, reason
honeyjar scan --min-risk high       # hide medium and low
honeyjar scan --json                # machine-readable
honeyjar scan --save                # also keep a metadata-only snapshot for `report`
```

Files are parsed in their own format (INI, TOML, YAML, JSON, dotenv, netrc),
never grepped. A secret is shown as at most 4 characters plus a keyed
fingerprint, such as `FAKE… 2555ecb4e188`. Group- or world-readable files
raise a finding's risk by one level. `scan` exits 1 on any critical finding,
so it can gate a script.

### report

```sh
honeyjar report                     # score and grade; compares the last two snapshots
honeyjar report --compare OLD NEW   # two snapshots
honeyjar report --html report.html  # one self-contained page: no JavaScript, strict CSP
```

The score is deterministic: see
[docs/scoring.md](https://github.com/leahweldon/honeyjar/blob/main/docs/scoring.md).
Snapshots hold no secret values.

### harden and undo

```sh
honeyjar harden                          # numbered plan with action IDs; nothing changes
honeyjar harden --apply --only npm-config,perm:~/.ssh
honeyjar undo --list
honeyjar undo <run-id>
```

- **Permissions:** credential files to 600, credential folders to 700.
- **Package managers:** no install scripts and a 7-day release cooldown for
  npm, pnpm, Yarn, Bun, pip and uv, matched to the oldest install found.
- **Shell history:** removes only the lines holding detected secrets.
- **Tokens:** moves npm, PyPI, git and shell-exported tokens into the
  [vault](#vault-and-exec).

Content changes are backed up with AES-256-GCM under a key held only in the OS
keychain. Each setting's trade-off and how to opt back in:
[docs/hardening.md](https://github.com/leahweldon/honeyjar/blob/main/docs/hardening.md).

### vault and exec

```sh
honeyjar vault store npm                              # hidden prompt, never an argument
honeyjar vault list                                   # names and dates, never values
honeyjar exec --secret npm=NPM_TOKEN -- npm publish   # the secret exists for this command only
```

On macOS every vault item trusts no application, so each read asks you first.

### tripwire

```sh
honeyjar tripwire plant --apply     # AWS profile, npm scope token, GitHub-token file, .env
honeyjar tripwire test              # harmless simulated worm; expects one alert per decoy
honeyjar tripwire status            # decoys and recent alerts
honeyjar tripwire remove --apply    # take them out, restoring any changed file
```

Decoys have real token shapes but are provably fake, and nothing legitimate
reads them, so an alert means: assume your real credentials were read too,
and rotate them. Alerts go to a desktop notification and an append-only log.

| Platform | Detection |
| --- | --- |
| Linux | `tripwire watch`: live, through inotify (also as a systemd user service). |
| macOS | `tripwire monitor`: live, through Apple's Endpoint Security, naming the process. |
| Both | `tripwire check`: access-time checks since the last run. |

#### Live macOS monitoring

```sh
honeyjar tripwire monitor install --apply   # writes your files and prints the root steps to run
honeyjar tripwire monitor status            # every part checked, with fixes in plain words
```

<img alt="Three macOS notifications titled 'honeyjar: decoy credential touched', each saying token-file:~/.config/release-bot/token was read by cat, with its pid and the signing ID com.apple.cat, and 'Rotate your real credentials.'" src="https://raw.githubusercontent.com/leahweldon/honeyjar/main/docs/images/tripwire-notification.png" width="420">

Apple's `eslogger` runs as a root daemon. A second root daemon, one
standard-library file that never opens a decoy, keeps only the events about
decoys. Your own agent alerts within about a second, naming the process, its
code signature and its parent. honeyjar never runs `sudo`: you run the
printed steps and grant Full Disk Access to `/usr/bin/eslogger`.

- **Install:** the agent needs honeyjar installed as a tool (above), not a
  checkout.
- **Background notice:** macOS then shows "App Background Activity: honeyjar
  can run in the background".
- **No lost alerts:** reads made while the agent is stopped are alerted when
  it starts.
- **Cost:** about 0.1% CPU for eslogger and near zero for the filter, at
  about 190 events a second.

Design, privacy and limits:
[docs/tripwire.md](https://github.com/leahweldon/honeyjar/blob/main/docs/tripwire.md#macos-tripwire-monitor-endpoint-security-live).

## What it protects against

- Plaintext tokens in the places credential stealers read first.
- Credential files that other local users can read.
- Install scripts and freshly published malicious versions, through package
  manager settings.
- Long-lived tokens readable by any process: they move to the keychain.
- Secrets left in shell history.
- Silent harvesting: decoys raise an alert when read.

## What it doesn't

- Malware already running as you: it can read what you can and ask the
  keychain. honeyjar raises the bar; it is not a sandbox.
- Credentials already stolen: honeyjar cannot revoke anything.
- Root or kernel compromise, and attackers who avoid decoys.
- Malicious packages themselves: honeyjar inspects no package and blocks no
  install.

Full list and assumptions:
[THREAT_MODEL.md](https://github.com/leahweldon/honeyjar/blob/main/THREAT_MODEL.md).

## Works alongside install-time firewalls

[Socket Firewall](https://docs.socket.dev/docs/socket-firewall-free) (`sfw`)
and Datadog's [Supply-Chain Firewall](https://github.com/DataDog/supply-chain-firewall)
(`scfw`) wrap `npm install` and `pip install` and block packages already known
to be malicious. They act before code arrives, using what is known at that
moment. honeyjar acts on what is left if something gets through anyway: fewer
secrets in plain sight, slower spread through install scripts and cooldowns,
and an alarm when something starts collecting. Use both.

## Lessons from real-world testing

- **A user-level uv cooldown breaks locked projects.** `exclude-newer` in
  `~/.config/uv/uv.toml` made uv re-resolve a project whose `uv.lock`
  already held newer packages, and the resolve failed. honeyjar now makes
  that setting opt-in and recommends a per-project `[tool.uv] exclude-newer`.
- **Machines have several npm and pip installs.** Apple's `/usr/bin/pip3`,
  Homebrew and version managers can each provide one, and all of them read
  the same user config, so a setting the oldest one does not know can break
  it. honeyjar checks every install it finds and writes only settings the
  oldest supports.
- **launchd cannot start programs in ~/Desktop, ~/Documents or
  ~/Downloads.** An agent run from a checkout's venv there exits 126 under
  macOS privacy protection. `monitor install` requires honeyjar installed as a
  tool, and `monitor status` explains exit codes in plain words.
- **Full Disk Access for `/usr/bin/eslogger` works on macOS 26.6.2.**
  Developers report that granting it to a bare command-line tool fails on
  some releases, but here the grant stuck and live alerts worked end to end.

## Supported platforms

| | Supported |
| --- | --- |
| macOS | Yes. Live tripwire alerts need macOS 13 or later; tested on macOS 26.6.2. |
| Linux | Yes. The keychain features need the Secret Service (`secret-tool`). |
| Windows | No: honeyjar relies on POSIX permissions and the macOS or Linux keychain. |
| Python | 3.12 and 3.13, tested in CI on Ubuntu and macOS. |

## Contributing

Bug reports and pull requests are welcome; see
[CONTRIBUTING.md](https://github.com/leahweldon/honeyjar/blob/main/CONTRIBUTING.md).
Tests run against a fake home and fail on any network access. Changes:
[CHANGELOG.md](https://github.com/leahweldon/honeyjar/blob/main/CHANGELOG.md).

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](https://github.com/leahweldon/honeyjar/blob/main/SECURITY.md),
which also explains how honeyjar handles keys, fingerprints and keychain
items.

## License

[MIT](https://github.com/leahweldon/honeyjar/blob/main/LICENSE)
