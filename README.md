# honeyjar

A local-first CLI that finds plaintext credentials on a developer machine in
the places supply-chain malware looks for them, helps you lock them down, and
plants decoys that warn you when something goes looking.

> **Status:** early development. `scan` and `report` work; `harden` and `tripwire` are stubs.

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

## Scan

`honeyjar scan` checks the credential files of npm/Yarn, PyPI/pip/uv, Cargo,
RubyGems, the GitHub CLI, git (`.git-credentials`, `.netrc`), AWS, gcloud,
Azure, Docker, Kubernetes and SSH, plus `.env` files, shell history and AI tool
configs (Claude, Cursor, Codex, Gemini, Continue, Copilot, Aider). Files are
parsed in their own format (INI, TOML, YAML, JSON, dotenv, netrc), never just
grepped.

Run it from the repository root against the fixture home. In a fresh
checkout the fixture files are world-readable (mode 644), so most findings are
raised one level; on a machine with owner-only credential files the same scan
reports 15 critical, 16 high and 2 medium. Output at 120 columns:

```sh
honeyjar scan --home tests/fixtures/fake_home
```

```text
Scanned tests/fixtures/fake_home (shown as ~)
Source            Risk       Type                    Location                Secret               Reason
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
npm / Yarn        critical   npm auth token          ~/.npmrc:2              FAKE… d79566e2e709   registry token can
                                                                                                  publish packages; file
                                                                                                  is world-readable
                  critical   npm auth token          ~/.yarnrc.yml:2         FAKE… 098c8813d71b   registry token can
                                                                                                  publish packages; file
                                                                                                  is world-readable

PyPI / pip        critical   package index           ~/.config/pip/pip.con   FAKE… a487cc781df4   package index
                             password                f:2                                          credentials stored in
                                                                                                  plaintext; file is
                                                                                                  world-readable
                  critical   pypi token              ~/.pypirc:8             FAKE… f72c1a82d94d   can publish packages;
                                                                                                  file is world-readable
                  critical   pypi token              ~/.pypirc:13            FAKE… be779db05166   TestPyPI credential,
                                                                                                  cannot publish to
                                                                                                  pypi.org; file is
                                                                                                  world-readable

Cargo             critical   cargo registry token    ~/.cargo/credentials.   FAKE… b2e4bcf7c29f   registry token can
                                                     toml:2                                       publish crates; file
                                                                                                  is world-readable

RubyGems          critical   rubygems api key        ~/.gem/credentials:2    FAKE… f6c9321ebb7f   API key can publish
                                                                                                  gems; file is
                                                                                                  world-readable

GitHub CLI        critical   github oauth token      ~/.config/gh/hosts.ym   FAKE… 432ac9f79fa6   GitHub CLI token,
                                                     l:3                                          usually with repo and
                                                                                                  workflow scopes; file
                                                                                                  is world-readable

git credentials   critical   git credential          ~/.git-credentials:1    FAKE… 289d84320bf7   plaintext credential
                                                                                                  for github.com, can
                                                                                                  usually push code;
                                                                                                  file is world-readable
                  critical   netrc password          ~/.netrc:3              FAKE… 04e8007a12bd   plaintext password for
                                                                                                  api.example.com; file
                                                                                                  is world-readable

AWS               critical   aws secret access key   ~/.aws/credentials:3    FAKE… 5dcec16828d8   long-lived cloud
                                                                                                  access key; file is
                                                                                                  world-readable
                  critical   aws secret access key   ~/.aws/credentials:7    FAKE… aac2e4ebf36d   temporary access key
                                                                                                  with a session token;
                                                                                                  file is world-readable
                  critical   aws session token       ~/.aws/credentials:8    FAKE… c536f119c458   temporary session
                                                                                                  token; file is
                                                                                                  world-readable

Google Cloud      critical   gcloud refresh token    ~/.config/gcloud/appl   FAKE… 6ca75f60475b   refresh token grants
                                                     ication_default_crede                        ongoing cloud access;
                                                     ntials.json:5                                file is world-readable
                  high       oauth client secret     ~/.config/gcloud/appl   FAKE… 9a7d1d88cbca   OAuth client secret
                                                     ication_default_crede                        paired with the
                                                     ntials.json:4                                refresh token; file is
                                                                                                  world-readable

Azure             critical   azure access token      ~/.azure/msal_token_c   FAKE… 1bbd226c2feb   short-lived cloud
                                                     ache.json:5                                  access token; file is
                                                                                                  world-readable
                  critical   azure refresh token     ~/.azure/msal_token_c   FAKE… be9b547707d9   refresh token grants
                                                     ache.json:11                                 ongoing cloud access;
                                                                                                  file is world-readable

Docker            critical   docker registry         ~/.docker/config.json   FAKE… 2300660deb44   registry credential
                             credential              :4                                           can push images; file
                                                                                                  is world-readable
                  critical   docker identity token   ~/.docker/config.json   FAKE… e7f5afb37b64   registry credential
                                                     :7                                           can push images; file
                                                                                                  is world-readable

Kubernetes        critical   kubernetes token        ~/.kube/config:16       FAKE… a9cf3fdb51b3   cluster credential for
                                                                                                  user fake-admin; file
                                                                                                  is world-readable

SSH keys          critical   ssh private key         ~/.ssh/id_ed25519:1     FAKE… afb4c1a2bb85   private key;
                                                                                                  passphrase protection
                                                                                                  could not be
                                                                                                  confirmed; file is
                                                                                                  world-readable
                  critical   ssh private key         ~/.ssh/id_rsa_deploy:   FAKE… 33f6143dcc8f   private key without a
                                                     1                                            passphrase; file is
                                                                                                  world-readable

.env files        critical   database password       ~/projects/webapp/.en   FAKE… 7996d03ed518   plaintext secret in a
                                                     v:2                                          .env file; file is
                                                                                                  world-readable
                  critical   stripe secret key       ~/projects/webapp/.en   FAKE… 10b28e204250   plaintext secret in a
                                                     v:3                                          .env file; file is
                                                                                                  world-readable
                  critical   anthropic api key       ~/projects/webapp/.en   FAKE… fca148668158   plaintext secret in a
                                                     v:4                                          .env file; file is
                                                                                                  world-readable
                  high       generic secret          ~/projects/api/.env.l   FAKE… 58146363301a   plaintext secret in a
                                                     ocal:1                                       .env file; file is
                                                                                                  world-readable

shell history     critical   openai api key          ~/.bash_history:2       FAKE… db3510144d3e   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   database password       ~/.bash_history:3       FAKE… 69efa7ee80bd   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   github token            ~/.zsh_history:2        FAKE… 350dfc183108   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   bearer token            ~/.zsh_history:3        FAKE… c878bea1df6e   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable

AI tool configs   critical   github token            ~/.claude.json:7        FAKE… 8861d917ac27   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
                  critical   openai api key          ~/.codex/auth.json:2    FAKE… f3e5987c4b30   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
                  critical   database password       ~/.cursor/mcp.json:6    FAKE… 18da8b8ee3da   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
33 findings in 25 files: 31 critical, 2 high, 0 medium, 0 low.

Good practice:
  ~/projects/api/.env.local:2 uses ${GITHUB_TOKEN} instead of a stored value
```

Every value is redacted: at most the first 4 characters, plus a fingerprint
(the start of a SHA-256 digest) that lets you match the same secret across
files without revealing it.

**Risk levels**

| Level    | Examples                                                                                               |
| -------- | ------------------------------------------------------------------------------------------------------ |
| critical | tokens that can publish packages (npm, PyPI, Cargo, RubyGems), GitHub/git push credentials, long-lived cloud keys and refresh tokens, Docker and cluster credentials |
| high     | unencrypted SSH keys, short-lived cloud tokens, database and index passwords, API keys in `.env`, history or AI tool configs |
| medium   | generic secrets and passwords identified by name only                                                  |
| low      | passphrase-protected SSH keys                                                                          |

A group- or world-readable file raises a finding one level. Placeholders
(`your-key-here`, empty values) and environment-variable references
(`${NPM_TOKEN}`) are not findings; references are listed as good practice.

**Options**

- `--json`: machine-readable output (`schema_version` 1).
- `--min-risk low|medium|high|critical`: hide findings below a level.
- `--root <dir>` (repeatable) and `--max-depth <n>`: where to look for `.env`
  files. The default is the home directory, depth 5, skipping hidden folders,
  `node_modules`, virtualenvs and build output, with a 50,000-entry and
  10-second budget.
- Exit status is `1` when any critical finding exists, so `honeyjar scan`
  can gate CI. Usage errors exit `2`.

## Report

`honeyjar report` scores credential hygiene from 0 to 100 with a letter grade.
The formula is deterministic and documented in [docs/scoring.md](docs/scoring.md):
findings are weighted by risk, extra findings from the same source count for
less, and no single source can pull the score below 60.

To track progress, save a snapshot before and after you clean up:

```sh
honeyjar scan --save           # before
# ...rotate tokens, delete files, move secrets to the keychain...
honeyjar scan --save           # after
honeyjar report --compare      # what was fixed, what is new, what changed risk
honeyjar report --list         # all snapshots
honeyjar report --compare OLD NEW   # two specific snapshots (IDs or unique prefixes)
```

Snapshots live in `~/.honeyjar/snapshots/` (owner-only) and hold only
metadata: time, honeyjar version, score, and per finding its source, type,
risk, `~`-relative path and fingerprint. No previews, no secret values.
Findings are matched across snapshots by fingerprint.

Output formats:

- terminal (default): score, risk and source summary, and changes;
- `--format markdown`: the full report, for pasting into notes or issues;
- `--html report.html`: a single self-contained page with score, summaries,
  findings, before/after changes and fix advice per credential type. It has no
  JavaScript and no external resources, carries a strict Content-Security-Policy,
  works offline, follows your light/dark preference, and is written with mode
  0600. It lists file locations, so share it with care.

The example below comes from the fixture home, via
`scripts/demo-report.sh /tmp/honeyjar-demo`. The script copies the fixture,
saves a snapshot, removes the npm, git and shell-history credentials, loosens
one SSH key's permissions, adds a new `.env` secret, saves again and writes the
report. It was rendered with headless Chrome at 1200×1400.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img alt="honeyjar HTML report for the fixture home: score 15 of 100, grade F, with 12 critical, 11 high and 3 medium findings, and a before/after section showing 8 fixed, 1 new, 1 risk changed and 24 unchanged" src="docs/images/report-light.png" width="800">
</picture>

## Plan

1. **Foundations:** CLI skeleton, fixtures, redaction, CI, docs.
2. **Scan:** detectors for each credential location, redacted findings. *(done)*
3. **Report:** scoring, snapshots, before/after, HTML and Markdown output. *(done)*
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
