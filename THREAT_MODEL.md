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
| Long-lived tokens readable by any process | `harden` moves supported secrets into the OS keychain. |
| Install scripts running on `npm install` and similar | `harden` suggests or applies safer package-manager settings. |
| Silent harvesting | `tripwire` plants decoys; reading one raises a local alert, so you know to rotate. |
| honeyjar itself leaking secrets | No network access, redacted output only, no secret values in reports or logs. |
| A shared report or snapshot used to guess secrets | Fingerprints are HMAC-SHA256 with a per-machine key that never leaves the machine, so guesses cannot be checked offline. |

## What honeyjar does not defend against

- **Malware already running as you.** It can read anything you can, can ask
  the keychain for secrets (subject to OS prompts), and can read secrets from
  environment variables and process memory. Keychain storage raises the bar;
  it is not a sandbox.
- **Credentials already stolen.** honeyjar cannot revoke anything. If a
  finding or tripwire suggests exposure, rotate the credential with its provider.
- **Root or kernel compromise**, or an attacker who disables honeyjar.
- **Targeted attackers who avoid decoys.** Tripwires catch broad harvesting,
  not an attacker who reads only one specific file.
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
- The OS keychain is available and unlocked only for that user.
- Tripwire alerts are local. Any future feature that needs a network call will
  be opt-in and documented in SECURITY.md first.
