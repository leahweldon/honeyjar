# Threat model

## The attack

Supply-chain malware lands on a developer machine through a dependency, an
editor extension or a dev tool, and runs with that developer's permissions.
Its usual goals:

1. **Harvest credentials.** Read well-known files and environment variables:
   `~/.npmrc`, `~/.pypirc`, `~/.config/gh/hosts.yml`, `~/.git-credentials`,
   `~/.aws/credentials`, gcloud and Azure token caches, `~/.docker/config.json`,
   `~/.kube/config`, `~/.ssh/id_*`, `.env` files, shell history, and API keys
   in AI tool and MCP server configs. Some attacks run secret-scanning tools
   or prompt a locally installed AI CLI to find more.
2. **Exfiltrate.** Send what it found to an attacker server or a public repo
   created with the victim's own GitHub token.
3. **Spread.** Use stolen npm, PyPI or GitHub tokens to publish poisoned
   versions of the victim's packages. Self-propagating npm worms in 2025 did
   exactly this.

This works because most tools store long-lived tokens as plaintext files in
predictable places, and installing a package can run arbitrary code.

## What honeyjar defends against

| Threat | Mitigation |
| --- | --- |
| Plaintext secrets sitting in known locations | `scan` finds them; `report` shows what is exposed. |
| Credentials readable by other local users | `harden` sets credential files to 600 and credential folders to 700. |
| Long-lived tokens readable by any process | `harden` moves npm, PyPI, git and shell-exported tokens (and, opt-in, AI tool config keys) into the OS keychain, and `honeyjar exec` hands them to one command at a time. On macOS, vault items trust no application, so a silent `security find-generic-password -w` gets a confirmation dialog instead of the secret. |
| Install scripts running on `npm install` and similar | `harden` disables install scripts where the tool supports it and sets a 7-day release cooldown, so freshly published malicious versions are skipped. |
| Secrets kept in shell history | `harden` removes the history lines that contain them and recommends ignore-space settings. |
| honeyjar's own changes going wrong | Dry run by default, confirmation per change, atomic edits, encrypted backups with the key in the OS keychain, and `honeyjar undo`. |
| Silent harvesting | `tripwire` plants decoy credentials. Reading a watched decoy raises a local alert (live with inotify on Linux; on macOS live with Endpoint Security through `tripwire monitor`, naming the process and its code signature, or at the next `tripwire check`), and a planted canarytokens.org AWS key emails you when it is used, so you know to rotate. |
| honeyjar's root component being turned against you | `tripwire monitor` runs only Apple's `eslogger` and one root-owned, standard-library filter file as root. The filter reads only its FIFO and a root-only list of decoy paths, never opens a decoy or any file an event names, parses no event (it searches lines for fixed strings), and writes only into its own root-owned folder. honeyjar never runs `sudo`; you run the printed steps. Full Disk Access goes to `/usr/bin/eslogger` only. |
| honeyjar itself leaking secrets | No network access, redacted output only, no secret values in reports or logs. |
| A shared report or snapshot used to guess secrets | Fingerprints are HMAC-SHA256 with a per-machine key that never leaves the machine, so guesses cannot be checked offline. |

## What honeyjar does not defend against

- **Malware already running as you.** It can read anything you can, can ask
  the keychain for secrets (subject to OS prompts), and can read secrets from
  environment variables and process memory. Keychain storage raises the bar;
  it is not a sandbox.
- **Secrets once they leave the keychain.** On macOS, a dialog answered
  with **Always Allow** makes later reads by that program silent; when the
  program is `security`, that means any process. On Linux, the Secret
  Service gives any process running as you every item while the keyring is
  unlocked. A command run with `honeyjar exec` and everything it starts can
  read the variable. Credentials moved into git's own keychain helper can be
  read back with `git credential fill` without a prompt. See
  [SECURITY.md](SECURITY.md#keychain-items-and-access-control).
- **Credentials already stolen.** honeyjar cannot revoke anything. If a
  finding or tripwire suggests exposure, rotate the credential with its provider.
- **Root or kernel compromise**, or an attacker who disables honeyjar.
- **Targeted attackers who avoid decoys.** Tripwires catch broad harvesting,
  not an attacker who reads only one specific file, or one that reads
  honeyjar's registry to learn which files are decoys.
- **Reads honeyjar cannot see.** Reads while `tripwire watch` or the
  monitor daemons are not running, reads by root that do not change access
  times, on macOS anything between checks beyond the first read, and events
  Endpoint Security drops when eslogger falls behind. Detection is after
  the fact: an alert means a decoy was read, not that the theft was
  stopped. See [docs/tripwire.md](docs/tripwire.md#threat-model).
- **Benign-reader spoofing on Linux, and trusted programs on macOS.** On
  Linux a reader is recognised by process name, which malware can choose.
  On macOS a reader must carry an Apple signing ID and be an Apple platform
  binary (or live in a SIP-protected folder), but malware that gets
  Spotlight or Time Machine to read a decoy for it is not caught.
- **Changes to eslogger's output.** Apple says it is not an API; a macOS
  update can change it so that honeyjar's parser stops matching, which
  shows as no alerts.
- **Tampering before you install the root side.** Staged copies under
  `~/.honeyjar/tripwire/monitor/` are yours until the printed `sudo install`
  commands copy them, so code running as you could change them first.
  `monitor install` prints their SHA-256, and `monitor status` checks the
  installed files against what honeyjar would install.
- **Secrets outside the scanned locations**, such as browser sessions,
  password managers, CI systems and cloud consoles.
- **Malicious code itself.** honeyjar does not inspect packages or block installs.
- **Someone with your fingerprint key.** Anyone who can read
  `~/.honeyjar/key` and a report can test guesses against its fingerprints.
  That requires access to your home directory, where the secrets themselves
  usually are.

## What `scan` does not look at

- Environment variables and process memory of the running session.
- OS keychains, password managers and browser storage.
- Encrypted or binary token stores (for example gcloud `credentials.db`,
  macOS MSAL caches).
- `.env` files inside hidden folders, `node_modules`, virtualenvs and build
  output, beyond the configured depth, or after the discovery budget runs out
  (a warning says so).
- Files outside the scanned home and `--root` directories, including symlink
  targets outside them.

## Assumptions

- honeyjar runs as the user whose home it inspects, and is installed from a
  trusted source.
- The OS keychain is available and unlocked only for that user, and the user
  reads keychain dialogs before answering them.
- Tripwire alerts are local. Any future feature that needs a network call will
  be opt-in and documented in SECURITY.md first.
- For `tripwire monitor`: System Integrity Protection is on (it protects
  `/usr/bin/eslogger`, `/usr/bin/python3` and the signing checks for benign
  readers), and the user reads the printed root steps before running them.
