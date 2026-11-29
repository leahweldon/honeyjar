# honeyjar

A local-first CLI that finds plaintext credentials on a developer machine in
the places supply-chain malware looks for them, helps you lock them down, and
plants decoys that warn you when something goes looking.

> **Status:** early development. `scan`, `report` and `harden` work; `tripwire` is a stub.

## What it will do

| Command             | Purpose                                                                                                         |
| ------------------- | --------------------------------------------------------------------------------------------------------------- |
| `honeyjar scan`     | Find plaintext secrets in npm/PyPI configs, GitHub CLI, git credentials, cloud CLIs, Docker, kube, SSH keys, `.env` files, shell history and AI tool configs. |
| `honeyjar harden`   | Tighten credential file permissions, package-manager safety settings and shell history. Dry run by default, encrypted backups, `honeyjar undo`. |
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
npm / Yarn        critical   npm auth token          ~/.npmrc:2              FAKE… 3fe11b424012   registry token can
                                                                                                  publish packages; file
                                                                                                  is world-readable
                  critical   npm auth token          ~/.yarnrc.yml:2         FAKE… b9bc79b84a03   registry token can
                                                                                                  publish packages; file
                                                                                                  is world-readable

PyPI / pip        critical   package index           ~/.config/pip/pip.con   FAKE… 2d6c38176032   package index
                             password                f:2                                          credentials stored in
                                                                                                  plaintext; file is
                                                                                                  world-readable
                  critical   pypi token              ~/.pypirc:8             FAKE… aa1b4165228b   can publish packages;
                                                                                                  file is world-readable
                  critical   pypi token              ~/.pypirc:13            FAKE… ad91f937897d   TestPyPI credential,
                                                                                                  cannot publish to
                                                                                                  pypi.org; file is
                                                                                                  world-readable

Cargo             critical   cargo registry token    ~/.cargo/credentials.   FAKE… 34a753e3b932   registry token can
                                                     toml:2                                       publish crates; file
                                                                                                  is world-readable

RubyGems          critical   rubygems api key        ~/.gem/credentials:2    FAKE… 4f19205f8506   API key can publish
                                                                                                  gems; file is
                                                                                                  world-readable

GitHub CLI        critical   github oauth token      ~/.config/gh/hosts.ym   FAKE… 6bbf9ca1959b   GitHub CLI token,
                                                     l:3                                          usually with repo and
                                                                                                  workflow scopes; file
                                                                                                  is world-readable

git credentials   critical   git credential          ~/.git-credentials:1    FAKE… e900e41efbec   plaintext credential
                                                                                                  for github.com, can
                                                                                                  usually push code;
                                                                                                  file is world-readable
                  critical   netrc password          ~/.netrc:3              FAKE… df367c82dee3   plaintext password for
                                                                                                  api.example.com; file
                                                                                                  is world-readable

AWS               critical   aws secret access key   ~/.aws/credentials:3    FAKE… 9deb9f4c03af   long-lived cloud
                                                                                                  access key; file is
                                                                                                  world-readable
                  critical   aws secret access key   ~/.aws/credentials:7    FAKE… 31533c045695   temporary access key
                                                                                                  with a session token;
                                                                                                  file is world-readable
                  critical   aws session token       ~/.aws/credentials:8    FAKE… 1cdb259a1f41   temporary session
                                                                                                  token; file is
                                                                                                  world-readable

Google Cloud      critical   gcloud refresh token    ~/.config/gcloud/appl   FAKE… 60e03c21da37   refresh token grants
                                                     ication_default_crede                        ongoing cloud access;
                                                     ntials.json:5                                file is world-readable
                  high       oauth client secret     ~/.config/gcloud/appl   FAKE… fbd1a3a42786   OAuth client secret
                                                     ication_default_crede                        paired with the
                                                     ntials.json:4                                refresh token; file is
                                                                                                  world-readable

Azure             critical   azure access token      ~/.azure/msal_token_c   FAKE… c3c9def9103e   short-lived cloud
                                                     ache.json:5                                  access token; file is
                                                                                                  world-readable
                  critical   azure refresh token     ~/.azure/msal_token_c   FAKE… afd4a629bc85   refresh token grants
                                                     ache.json:11                                 ongoing cloud access;
                                                                                                  file is world-readable

Docker            critical   docker registry         ~/.docker/config.json   FAKE… 3572566753c8   registry credential
                             credential              :4                                           can push images; file
                                                                                                  is world-readable
                  critical   docker identity token   ~/.docker/config.json   FAKE… dd1daaa237f6   registry credential
                                                     :7                                           can push images; file
                                                                                                  is world-readable

Kubernetes        critical   kubernetes token        ~/.kube/config:16       FAKE… f9c32fa97456   cluster credential for
                                                                                                  user fake-admin; file
                                                                                                  is world-readable

SSH keys          critical   ssh private key         ~/.ssh/id_ed25519:1     FAKE… e43fce4a821a   private key;
                                                                                                  passphrase protection
                                                                                                  could not be
                                                                                                  confirmed; file is
                                                                                                  world-readable
                  critical   ssh private key         ~/.ssh/id_rsa_deploy:   FAKE… 1d1fc6b470f8   private key without a
                                                     1                                            passphrase; file is
                                                                                                  world-readable

.env files        critical   database password       ~/projects/webapp/.en   FAKE… 73f5239b538b   plaintext secret in a
                                                     v:2                                          .env file; file is
                                                                                                  world-readable
                  critical   stripe secret key       ~/projects/webapp/.en   FAKE… a0da904ae39d   plaintext secret in a
                                                     v:3                                          .env file; file is
                                                                                                  world-readable
                  critical   anthropic api key       ~/projects/webapp/.en   FAKE… 702966576a25   plaintext secret in a
                                                     v:4                                          .env file; file is
                                                                                                  world-readable
                  high       generic secret          ~/projects/api/.env.l   FAKE… 742aaf86da28   plaintext secret in a
                                                     ocal:1                                       .env file; file is
                                                                                                  world-readable

shell history     critical   openai api key          ~/.bash_history:2       FAKE… 075bee8b7557   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   database password       ~/.bash_history:3       FAKE… 9706ff0f5ba0   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   github token            ~/.zsh_history:2        FAKE… 626a4630904d   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   bearer token            ~/.zsh_history:3        FAKE… 07af99b4fe2b   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable

AI tool configs   critical   github token            ~/.claude.json:7        FAKE… e3fbcfb9b452   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
                  critical   openai api key          ~/.codex/auth.json:2    FAKE… 1c0787bb53a8   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
                  critical   database password       ~/.cursor/mcp.json:6    FAKE… 573065ea6231   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
33 findings in 26 files: 31 critical, 2 high, 0 medium, 0 low.

Good practice:
  ~/projects/api/.env.local:2 uses ${GITHUB_TOKEN} instead of a stored value
```

Every value is redacted: at most the first 4 characters, plus a fingerprint
that lets you match the same secret across files and scans without revealing
it. Fingerprints are HMAC-SHA256 (`hmac-sha256:…`) with a random key that
honeyjar creates on first run at `~/.honeyjar/key` (mode 0600, announced once
on stderr). They are stable on your machine but useless elsewhere: a shared
report cannot be used to test guesses of a short password. See
[SECURITY.md](SECURITY.md#fingerprint-key).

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

- `--json`: machine-readable output (`schema_version` 2).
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
metadata: time, honeyjar version, score, the public ID of the fingerprint key,
and per finding its source, type, risk, `~`-relative path and fingerprint. No
previews, no secret values, never the key itself. Findings are matched across
snapshots by fingerprint, so only snapshots made with the same key can be
compared. Snapshots from honeyjar versions before keyed fingerprints
(schema 1) are skipped with a warning.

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

## Harden

`honeyjar harden` turns findings into a numbered plan. On its own it is a dry
run and changes nothing. With `--apply` it asks before each action:
`[y]es/[n]o/[a]ll/[q]uit`. `--only 1,3-5` picks actions. Each run can be
reverted with `honeyjar undo`.

It fixes three things:

- **Permissions:** credential files to 600 and credential folders (`~/.ssh`,
  `~/.aws`, `~/.docker`, `~/.kube`, `~/.honeyjar` and others) to 700.
- **Package-manager settings:** no install scripts and a 7-day release
  cooldown for npm, pnpm, Yarn, Bun, pip and uv, if they are configured.
- **Shell history:** removes only the lines that contain detected secrets.

The plan explains the trade-off of each package-manager setting and how to opt
a project or package back in; see [docs/hardening.md](docs/hardening.md#trade-offs-and-opting-back-in).
Anything that needs a login, a rotation or a judgement call is listed as advice
and never automated.

Before changing a file's content, honeyjar backs it up to
`~/.honeyjar/backups/<run-id>/`, encrypted with AES-256-GCM. The key is held
only in the OS keychain: macOS Keychain or the Linux Secret Service. Without a
keychain it will not change file contents. Edits keep comments and
formatting, are atomic, and are idempotent. After `--apply` it saves before
and after snapshots and prints the score change. Details, risks and sources:
[docs/hardening.md](docs/hardening.md).

Dry run on a copy of the fixture home, with one folder and one file loosened
so permission fixes show up (output at 120 columns):

```sh
cp -R tests/fixtures/fake_home /tmp/demo/fake_home && cd /tmp/demo
chmod -R go-rwx fake_home && chmod 755 fake_home/.aws && chmod 644 fake_home/.netrc
honeyjar harden --home fake_home
```

```text
Hardening plan for fake_home
Plan
 #   Action        File                         Change                       Why                          Reversible
────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
 1   permissions   ~/.aws                       chmod 700 (now 755)          credential folder is         yes
                                                                             readable or writable by
                                                                             other users
 2   permissions   ~/.netrc                     chmod 600 (now 644)          credential file is           yes
                                                                             readable or writable by
                                                                             other users
 3   settings      ~/.npmrc                     set ignore-scripts=true,     npm: block install scripts   yes, backed up
                                                min-release-age=7            and versions newer than 7
                                                                             days (min-release-age
                                                                             needs npm 11.10+)
 4   settings      ~/.config/pnpm/config.yaml   set minimumReleaseAge:       pnpm: hold back versions     yes, backed up
                                                10080,                       newer than 7 days and keep
                                                dangerouslyAllowAllBuilds:   dependency builds opt-in
                                                false
 5   settings      ~/.yarnrc.yml                set npmMinimalAgeGate:       yarn: keep dependency        yes, backed up
                                                "1w"                         scripts off and hold back
                                                                             versions newer than 1 week
                                                                             (npmMinimalAgeGate needs
                                                                             Yarn 4.10+; older Yarn
                                                                             rejects unknown settings)
 6   settings      ~/.bunfig.toml               set [install]                bun: hold back versions      yes, backed up
                                                minimumReleaseAge = 604800   newer than 7 days
                                                                             (dependency scripts are
                                                                             already opt-in)
 7   settings      ~/.config/pip/pip.conf       set [global]                 pip: hold back uploads       yes, backed up
                                                uploaded-prior-to = P7D      newer than 7 days
                                                                             (relative values need pip
                                                                             26.1+)
 8   settings      ~/.config/uv/uv.toml         set exclude-newer = "1       uv: hold back uploads        yes, backed up
                                                week"                        newer than 1 week
                                                                             (relative values need uv
                                                                             0.9.17+)
 9   history       ~/.bash_history              remove 2 lines (2, 3)        shell history keeps          yes, backed up
                                                                             secrets typed on the
                                                                             command line
10   history       ~/.zsh_history               remove 2 lines (2, 3)        shell history keeps          yes, backed up
                                                                             secrets typed on the
                                                                             command line

Trade-offs and how to opt back in
  #3 npm. Trade-off: packages with a build step (native modules, node-gyp) will not build, and new releases, including urgent fixes, arrive 7 days late. Opt back in: one install: `npm install --ignore-scripts=false`; one package: `npm rebuild <pkg> --ignore-scripts=false`; one project: `ignore-scripts=false` in its .npmrc; skip the cooldown for some packages: `min-release-age-exclude[]=<pkg or glob>`.
  #4 pnpm. Trade-off: dependencies with build scripts fail the install until approved, and new releases arrive 7 days late. Opt back in: `pnpm approve-builds <pkg>`, or `allowBuilds: {<pkg>: true}` in pnpm-workspace.yaml (pnpm 11; pnpm 10 used `onlyBuiltDependencies`); skip the cooldown: `minimumReleaseAgeExclude: [<pkg>]`.
  #5 yarn. Trade-off: dependencies with postinstall scripts are not built, and new releases arrive a week late. Opt back in: `"dependenciesMeta": {"<pkg>": {"built": true}}` in the root package.json; exempt from the age gate: `npmPreapprovedPackages: [<pkg or glob>]` in the project's .yarnrc.yml.
  #6 bun. Trade-off: new releases, including urgent fixes, arrive 7 days late. Opt back in: builds: `bun pm trust <pkg>` or `"trustedDependencies": [...]` in package.json (it replaces Bun's built-in list); cooldown: `minimumReleaseAgeExcludes = ["<pkg>"]` under [install], or `bun install --minimum-release-age-excludes <pkg>` for one install.
  #7 pip. Trade-off: new releases, including urgent fixes, are invisible for 7 days; pip has no per-package exemption. Opt back in: one command: `pip install --uploaded-prior-to <ISO date> <pkg>` (the command line overrides pip.conf), or `pip install --isolated ...`, which ignores all user configuration including index settings.
  #8 uv. Trade-off: new releases, including urgent fixes, are invisible for a week. Opt back in: exempt packages: `exclude-newer-package = { <pkg> = false }` in uv.toml or [tool.uv]; one command: `--exclude-newer-package <pkg>=false`; a project's own settings override the user uv.toml.

Advice (not automated)
  Shell history: Keep secrets out of history: in zsh add `setopt HIST_IGNORE_SPACE` to ~/.zshrc, in bash add `HISTCONTROL=ignorespace` to ~/.bashrc, then start a command with a space to keep it out. Close other open shells after cleaning: a running shell can write its in-memory history back to the file.
  pip builds: Building a source distribution runs its code. `only-binary = :all:` in pip.conf refuses source builds, but packages without wheels will then fail to install.
  uv builds: `no-build = true` in uv.toml refuses to build source distributions; packages without wheels will then fail to install.
  aws secret access key (2): Deactivate the key in IAM and move to short-lived credentials: `aws configure sso` or credential_process with a vault.
  github token (2): Revoke it in GitHub settings, replace it with a fine-grained token limited to the repos it needs, and load it from a secret manager when needed.
  npm auth token (2): Revoke it in your npm account settings, create a granular token limited to the packages you publish, and reference it as ${NPM_TOKEN} in .npmrc instead of a literal.
  pypi token (2): Revoke it on PyPI and switch to trusted publishing from CI, or a project-scoped token stored in the OS keychain via keyring.
  azure refresh token (1): Run `az logout` to clear the token cache, and keep sign-in sessions short.
  cargo registry token (1): Revoke it on crates.io, then use cargo's credential-provider setting with the OS keychain (cargo:macos-keychain, cargo:libsecret or cargo:wincred).
  docker identity token (1): Run `docker logout` and configure a credential helper so tokens live in the OS keychain.
  docker registry credential (1): Run `docker logout` for the registry and configure a credential helper (credsStore) so Docker uses the OS keychain.
  gcloud refresh token (1): Run `gcloud auth application-default revoke` and log in again only when you need application default credentials.
  git credential (1): Switch git to a keychain helper (osxkeychain, libsecret or Git Credential Manager), delete ~/.git-credentials, and revoke the stored token.
  github oauth token (1): Run `gh auth logout` then `gh auth login` so gh stores the token in the OS keychain instead of hosts.yml.
  kubernetes token (1): Replace static tokens with an exec credential plugin (cloud CLI or OIDC login) that issues short-lived tokens.
  netrc password (1): Remove the entry from ~/.netrc and use the tool's own keychain-backed login instead.
  rubygems api key (1): Revoke it on rubygems.org, create a scoped key with MFA required, and avoid keeping it in ~/.gem/credentials.
  database password (3): Take the password out of the connection string and load it from a secret manager or environment at run time; rotate it if the file was shared.
  openai api key (2): Revoke it in the OpenAI dashboard, create a project-scoped key, and load it from a secret manager rather than a config file.
  ssh private key (2): Add a passphrase (`ssh-keygen -p -f <key>`) or move the key to a hardware token or the OS agent; remove keys you no longer use.
  anthropic api key (1): Revoke it in the Anthropic console, create a new key with a spend limit, and load it from a secret manager rather than a file.
  aws session token (1): Session tokens expire, but do not keep them in files: let the AWS CLI's SSO cache or a credential_process supply them.
  azure access token (1): Run `az logout` when you are done to clear cached tokens.
  bearer token (1): Revoke the token, and pass secrets to commands through environment variables or files rather than the command line. Delete the history line.
  package index password (1): Move index credentials into the OS keychain (keyring) or a credential helper and drop them from the index URL.
  stripe secret key (1): Roll the key in the Stripe dashboard and use a restricted key with only the permissions the app needs.
  generic secret (1): Move it into a secret manager or the OS keychain and reference it from the environment.
  oauth client secret (1): This is paired with the gcloud refresh token; revoking application default credentials removes both.

Dry run: nothing was changed. Apply with `honeyjar harden --apply` (add `--only 1,3-5` to choose actions).
```

## Plan

1. **Foundations:** CLI skeleton, fixtures, redaction, CI, docs.
2. **Scan:** detectors for each credential location, redacted findings. *(done)*
3. **Report:** scoring, snapshots, before/after, HTML and Markdown output. *(done)*
4. **Harden:** permissions, package-manager settings and shell history with dry run, encrypted backups and undo *(done)*; moving secrets into the OS keychain next.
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
