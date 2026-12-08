# honeyjar

A local-first CLI that finds plaintext credentials on a developer machine in
the places supply-chain malware looks for them, helps you lock them down, and
plants decoys that warn you when something goes looking.

> **Status:** early development. `scan`, `report`, `harden`, `vault`, `exec` and
> `tripwire` work.
>
> **Supported platforms:** macOS and Linux. CI tests both (macos-latest and
> ubuntu-latest). Windows is not supported: honeyjar relies on POSIX file
> permissions, and its OS keychain backends are the macOS Keychain and the
> Linux Secret Service.

## What it does

| Command             | Purpose                                                                                                         |
| ------------------- | --------------------------------------------------------------------------------------------------------------- |
| `honeyjar scan`     | Find plaintext secrets in npm/PyPI configs, GitHub CLI, git credentials, cloud CLIs, Docker, kube, SSH keys, `.env` files, shell history and AI tool configs. |
| `honeyjar harden`   | Tighten credential file permissions, package-manager safety settings and shell history, and move plaintext tokens into the OS keychain. Dry run by default, encrypted backups, `honeyjar undo`. |
| `honeyjar vault`    | Keep named secrets in the OS keychain: `store`, `list`, `rm`.                                                   |
| `honeyjar exec`     | Run one command with vault secrets in its environment only.                                                     |
| `honeyjar tripwire` | Plant decoy credentials and raise a local alert when something reads them.                                      |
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
npm / Yarn        critical   npm auth token          ~/.npmrc:2              FAKE… 2555ecb4e188   registry token can
                                                                                                  publish packages; file
                                                                                                  is world-readable
                  critical   npm auth token          ~/.yarnrc.yml:2         FAKE… 0f09b400155a   registry token can
                                                                                                  publish packages; file
                                                                                                  is world-readable

PyPI / pip        critical   package index           ~/.config/pip/pip.con   FAKE… d6214e22ca0e   package index
                             password                f:2                                          credentials stored in
                                                                                                  plaintext; file is
                                                                                                  world-readable
                  critical   pypi token              ~/.pypirc:8             FAKE… 94c4746e5b49   can publish packages;
                                                                                                  file is world-readable
                  critical   pypi token              ~/.pypirc:13            FAKE… 5a3eddc9230f   TestPyPI credential,
                                                                                                  cannot publish to
                                                                                                  pypi.org; file is
                                                                                                  world-readable

Cargo             critical   cargo registry token    ~/.cargo/credentials.   FAKE… c5c94d7e3ce8   registry token can
                                                     toml:2                                       publish crates; file
                                                                                                  is world-readable

RubyGems          critical   rubygems api key        ~/.gem/credentials:2    FAKE… dd99c0485301   API key can publish
                                                                                                  gems; file is
                                                                                                  world-readable

GitHub CLI        critical   github oauth token      ~/.config/gh/hosts.ym   FAKE… 168f9b7ed8c7   GitHub CLI token,
                                                     l:3                                          usually with repo and
                                                                                                  workflow scopes; file
                                                                                                  is world-readable

git credentials   critical   git credential          ~/.git-credentials:1    FAKE… fe452cfea6f4   plaintext credential
                                                                                                  for github.com, can
                                                                                                  usually push code;
                                                                                                  file is world-readable
                  critical   netrc password          ~/.netrc:3              FAKE… db35c0b410af   plaintext password for
                                                                                                  api.example.com; file
                                                                                                  is world-readable

AWS               critical   aws secret access key   ~/.aws/credentials:3    FAKE… 628a3092f173   long-lived cloud
                                                                                                  access key; file is
                                                                                                  world-readable
                  critical   aws secret access key   ~/.aws/credentials:7    FAKE… 796db09b4336   temporary access key
                                                                                                  with a session token;
                                                                                                  file is world-readable
                  critical   aws session token       ~/.aws/credentials:8    FAKE… ed9fb9cfc092   temporary session
                                                                                                  token; file is
                                                                                                  world-readable

Google Cloud      critical   gcloud refresh token    ~/.config/gcloud/appl   FAKE… 7768b7838d94   refresh token grants
                                                     ication_default_crede                        ongoing cloud access;
                                                     ntials.json:5                                file is world-readable
                  high       oauth client secret     ~/.config/gcloud/appl   FAKE… d5bccdf8d605   OAuth client secret
                                                     ication_default_crede                        paired with the
                                                     ntials.json:4                                refresh token; file is
                                                                                                  world-readable

Azure             critical   azure access token      ~/.azure/msal_token_c   FAKE… adb4af3666eb   short-lived cloud
                                                     ache.json:5                                  access token; file is
                                                                                                  world-readable
                  critical   azure refresh token     ~/.azure/msal_token_c   FAKE… b2421bac5734   refresh token grants
                                                     ache.json:11                                 ongoing cloud access;
                                                                                                  file is world-readable

Docker            critical   docker registry         ~/.docker/config.json   FAKE… 9fa1152ebef4   registry credential
                             credential              :4                                           can push images; file
                                                                                                  is world-readable
                  critical   docker identity token   ~/.docker/config.json   FAKE… 9edb61491caa   registry credential
                                                     :7                                           can push images; file
                                                                                                  is world-readable

Kubernetes        critical   kubernetes token        ~/.kube/config:16       FAKE… 898b419eeeb6   cluster credential for
                                                                                                  user fake-admin; file
                                                                                                  is world-readable

SSH keys          critical   ssh private key         ~/.ssh/id_ed25519:1     FAKE… 082297d84755   private key;
                                                                                                  passphrase protection
                                                                                                  could not be
                                                                                                  confirmed; file is
                                                                                                  world-readable
                  critical   ssh private key         ~/.ssh/id_rsa_deploy:   FAKE… d26cecca1375   private key without a
                                                     1                                            passphrase; file is
                                                                                                  world-readable

.env files        critical   database password       ~/projects/webapp/.en   FAKE… e0dce9183e6a   plaintext secret in a
                                                     v:2                                          .env file; file is
                                                                                                  world-readable
                  critical   stripe secret key       ~/projects/webapp/.en   FAKE… 33fcb6cc2b23   plaintext secret in a
                                                     v:3                                          .env file; file is
                                                                                                  world-readable
                  critical   anthropic api key       ~/projects/webapp/.en   FAKE… 4dd5175e9dbd   plaintext secret in a
                                                     v:4                                          .env file; file is
                                                                                                  world-readable
                  high       generic secret          ~/projects/api/.env.l   FAKE… 0125f06bad7c   plaintext secret in a
                                                     ocal:1                                       .env file; file is
                                                                                                  world-readable

shell history     critical   openai api key          ~/.bash_history:2       FAKE… 1f87f8eb27c2   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   database password       ~/.bash_history:3       FAKE… d4ddada31987   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   github token            ~/.zsh_history:2        FAKE… 4f5822486971   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable
                  critical   bearer token            ~/.zsh_history:3        FAKE… a89f44aa6a8e   typed on the command
                                                                                                  line and kept in shell
                                                                                                  history; file is
                                                                                                  world-readable

AI tool configs   critical   github token            ~/.claude.json:7        FAKE… 57fe6bbdc489   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
                  critical   openai api key          ~/.codex/auth.json:2    FAKE… 48dd4205ebb0   secret in an AI tool
                                                                                                  config, readable by
                                                                                                  coding agents and MCP
                                                                                                  servers; file is
                                                                                                  world-readable
                  critical   database password       ~/.cursor/mcp.json:6    FAKE… c9c60be0e8dd   secret in an AI tool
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
`[y]es/[n]o/[a]ll/[q]uit`. Every action has a stable ID (`perm:~/.ssh`,
`npm-config`, `history:~/.zsh_history`), and `--only` picks actions by ID or
number; the rest are shown as `skipped (not selected)`. Opt-in actions run
only when you name them by ID, e.g. `--only uv-config`. Each run can be
reverted with `honeyjar undo`.

It fixes four things:

- **Permissions:** credential files to 600 and credential folders (`~/.ssh`,
  `~/.aws`, `~/.docker`, `~/.kube`, `~/.honeyjar` and others) to 700.
- **Package-manager settings:** no install scripts and a 7-day release
  cooldown for npm, pnpm, Yarn, Bun, pip and uv. Existing user configs are
  edited; for a tool that is installed but has no user config, honeyjar
  creates one (`honeyjar undo` deletes it).
  - honeyjar checks the version of every install it finds (never Yarn's) and
    leaves out settings the oldest one does not support, with advice such as
    "Upgrade pip to 26.1.0 to enable uploaded-prior-to".
  - The user-level uv cooldown is **opt-in**: it applies to every uv project
    and can make locked projects unresolvable. honeyjar recommends a
    per-project `[tool.uv] exclude-newer` instead.
- **Shell history:** removes only the lines that contain detected secrets.
- **Plaintext tokens:** moves them into the [vault](#vault) and leaves a
  reference or a comment behind. Each secret is stored and read back before
  the file is touched; if that fails, nothing changes.
  - `migrate:npm`: `_authToken` in `~/.npmrc` becomes `${NPM_TOKEN?}`. Publish
    with `honeyjar exec --secret npm=NPM_TOKEN -- npm publish`.
  - `migrate:pypi`: password lines leave `~/.pypirc`. Upload with
    `honeyjar exec --secret pypi=TWINE_PASSWORD -- twine upload dist/*`.
  - `migrate:git-credentials`: imports `~/.git-credentials` into git's
    osxkeychain or libsecret helper, points `credential.helper` at it and
    deletes the file.
  - `migrate:ai-config:<path>`: API keys exported in shell startup files
    (`~/.zshrc`, `~/.bashrc`, ...) become a comment naming the vault item.
    Keys in AI tool JSON configs move only when you name the action
    (opt-in), because whether each tool reads them from the environment is
    not verified.
  - Advice only: `gh auth login` (keychain storage), Docker `credsStore`,
    and SSO or other short-lived logins for cloud CLIs.

The plan explains the trade-off of each package-manager setting and how to opt
a project or package back in; see [docs/hardening.md](docs/hardening.md#trade-offs-and-opting-back-in).
Anything that needs a login, a rotation or a judgement call is listed as advice
and never automated. Settings and permissions that are already fine are listed
under "Already in place". On narrow terminals the plan switches from a table
to one block per action, so paths are never split.

Before changing a file's content, honeyjar backs it up to
`~/.honeyjar/backups/<run-id>/`, encrypted with AES-256-GCM. The key is held
only in the OS keychain: macOS Keychain or the Linux Secret Service. Without a
keychain it will not change file contents. Edits keep comments and
formatting, are atomic, and are idempotent. After `--apply` it saves before
and after snapshots and prints the score change. Settings alone do not change
the score, and honeyjar says so. Details, risks and sources:
[docs/hardening.md](docs/hardening.md).

Dry run on a copy of the fixture home, with one folder and one file loosened
so permission fixes show up. It was run with an empty `PATH`; honeyjar still
looks in the usual install folders, where it found npm, pip and git. At 120
columns the long migration IDs do not fit a table, so the plan is shown as
blocks:

```sh
cp -R tests/fixtures/fake_home /tmp/demo/fake_home && cd /tmp/demo
chmod -R go-rwx fake_home && chmod 755 fake_home/.aws && chmod 644 fake_home/.netrc
honeyjar harden --home fake_home
```

```text
Hardening plan for fake_home
Plan
  1  perm:~/.aws
     File       ~/.aws
     Change     chmod 700 (currently 755)
     Why        credential folder is readable or writable by other users
     Reversible yes
     Status     selected

  2  perm:~/.netrc
     File       ~/.netrc
     Change     chmod 600 (currently 644)
     Why        credential file is readable or writable by other users
     Reversible yes
     Status     selected

  3  npm-config
     File       ~/.npmrc
     Change     set ignore-scripts=true
     Why        npm: block install scripts and versions newer than 7 days (min-release-age needs npm 11.10+)
     Reversible yes, backed up
     Status     selected

  4  pnpm-config
     File       ~/.config/pnpm/config.yaml
     Change     set minimumReleaseAge: 10080, dangerouslyAllowAllBuilds: false
     Why        pnpm: hold back versions newer than 7 days and keep dependency builds opt-in
     Reversible yes, backed up
     Status     selected

  5  yarn-config
     File       ~/.yarnrc.yml
     Change     set npmMinimalAgeGate: "1w"
     Why        yarn: keep dependency scripts off and hold back versions newer than 1 week (npmMinimalAgeGate needs Yarn 4.10+; older Yarn rejects unknown settings)
     Reversible yes, backed up
     Status     selected

  6  bun-config
     File       ~/.bunfig.toml
     Change     set [install] minimumReleaseAge = 604800
     Why        bun: hold back versions newer than 7 days (dependency scripts are already opt-in)
     Reversible yes, backed up
     Status     selected

  7  uv-config
     File       ~/.config/uv/uv.toml
     Change     set exclude-newer = "1 week"
     Why        uv: hold back uploads newer than 1 week in EVERY uv project on this machine (relative values need uv 0.9.17+); opt-in only
     Reversible yes, backed up
     Status     opt-in: add with --only uv-config

  8  history:~/.bash_history
     File       ~/.bash_history
     Change     remove 2 lines (2, 3)
     Why        shell history keeps secrets typed on the command line
     Reversible yes, backed up
     Status     selected

  9  history:~/.zsh_history
     File       ~/.zsh_history
     Change     remove 2 lines (2, 3)
     Why        shell history keeps secrets typed on the command line
     Reversible yes, backed up
     Status     selected

 10  migrate:npm
     File       ~/.npmrc
     Change     move 1 secret to the vault (npm)
     Why        literal registry token in ~/.npmrc; it becomes a ${NPM_TOKEN?} reference
     Reversible yes, backed up
     Status     selected

 11  migrate:pypi
     File       ~/.pypirc
     Change     move 2 secrets to the vault (pypi, pypi-testpypi)
     Why        literal upload token in ~/.pypirc; the password line is removed
     Reversible yes, backed up
     Status     selected

 12  migrate:ai-config:~/.claude.json
     File       ~/.claude.json
     Change     move 1 secret to the vault (github-personal-access-token)
     Why        API key stored in an AI tool config (opt-in: tool behaviour not verified)
     Reversible yes, backed up
     Status     opt-in: add with --only migrate:ai-config:~/.claude.json

 13  migrate:ai-config:~/.codex/auth.json
     File       ~/.codex/auth.json
     Change     move 1 secret to the vault (openai-api-key)
     Why        API key stored in an AI tool config (opt-in: tool behaviour not verified)
     Reversible yes, backed up
     Status     opt-in: add with --only migrate:ai-config:~/.codex/auth.json

 14  migrate:git-credentials
     File       ~/.git-credentials
     Change     import 1 credential (github.com) into git-credential-osxkeychain, set credential.helper = osxkeychain in ~/.gitconfig, delete this file
     Why        plaintext git credentials
     Reversible yes, backed up
     Status     selected


Trade-offs and how to opt back in
  npm-config: Trade-off: packages with a build step (native modules, node-gyp) will not build, and new releases, including urgent fixes, arrive 7 days late. Opt back in: one install: `npm install --ignore-scripts=false`; one package: `npm rebuild <pkg> --ignore-scripts=false`; one project: `ignore-scripts=false` in its .npmrc; skip the cooldown for some packages (npm 12+): `min-release-age-exclude[]=<pkg or glob>`.
  pnpm-config: Trade-off: dependencies with build scripts fail the install until approved, and new releases arrive 7 days late. Opt back in: `pnpm approve-builds <pkg>`, or `allowBuilds: {<pkg>: true}` in pnpm-workspace.yaml (pnpm 11; pnpm 10 used `onlyBuiltDependencies`); skip the cooldown: `minimumReleaseAgeExclude: [<pkg>]`.
  yarn-config: Trade-off: dependencies with postinstall scripts are not built, and new releases arrive a week late. Opt back in: `"dependenciesMeta": {"<pkg>": {"built": true}}` in the root package.json; exempt from the age gate: `npmPreapprovedPackages: [<pkg or glob>]` in the project's .yarnrc.yml.
  bun-config: Trade-off: new releases, including urgent fixes, arrive 7 days late. Opt back in: builds: `bun pm trust <pkg>` or `"trustedDependencies": [...]` in package.json (it replaces Bun's built-in list); cooldown: `minimumReleaseAgeExcludes = ["<pkg>"]` under [install], or `bun install --minimum-release-age-excludes <pkg>` for one install.
  uv-config: Trade-off: a user-level cutoff applies to every uv project: a project whose uv.lock includes packages newer than the cutoff can fail to resolve (uv reports a global exclude-newer cutoff). Prefer a per-project cooldown (see advice). Opt back in: exempt one project: `exclude-newer = false` in its [tool.uv]; one command: `--exclude-newer false`; exempt packages: `exclude-newer-package = { <pkg> = false }`.
  migrate:npm: Trade-off: npm sees the token only when run under honeyjar exec; installing public packages works without it. pnpm expands ${NAME} in ~/.npmrc, but its handling of the `?` form is not documented. Run the commands that need it with `honeyjar exec --secret npm=NPM_TOKEN -- <command>`.
  migrate:pypi: Trade-off: twine reads TWINE_PASSWORD (uv publish reads UV_PUBLISH_TOKEN), so uploads need honeyjar exec; the username stays in ~/.pypirc. Run the commands that need it with `honeyjar exec --secret pypi=TWINE_PASSWORD -- <command>`.
  migrate:ai-config:~/.claude.json: Trade-off: the value becomes ${NAME}; Claude Code documents this expansion for .mcp.json MCP servers, and support in ~/.claude.json is inferred, so start Claude under honeyjar exec. Run the commands that need it with `honeyjar exec --secret github-personal-access-token=GITHUB_PERSONAL_ACCESS_TOKEN -- <command>`.
  migrate:ai-config:~/.codex/auth.json: Trade-off: the entry is removed; whether the tool reads the variable from its environment is not verified. Run the commands that need it with `honeyjar exec --secret openai-api-key=OPENAI_API_KEY -- <command>`.
  migrate:git-credentials: Trade-off: git asks the osxkeychain helper for these from now on. The helper is trusted to read what it stored, so a program running as you can still get them with `git credential fill`: they are off disk, not out of reach.

Already in place
  perm:~/.ssh: already 700
  perm:~/.docker: already 700
  perm:~/.kube: already 700
  perm:~/.honeyjar: already 700
  perm:~/.azure: already 700
  perm:~/.config/gh: already 700
  perm:~/.config/gcloud: already 700
  perm: 22 credential files are already readable only by you
  yarn-config: enableScripts already off in ~/.yarnrc.yml

Advice (not automated)
  npm version unknown: `/usr/local/bin/npm --version` did not report a version, so honeyjar skipped the npm settings that need a minimum version. Check the version yourself.
  Upgrade pip to 26.1.0 to enable uploaded-prior-to: pip 21.2.4 is installed; uploaded-prior-to needs 26.1.0 or later, so honeyjar left it out. The other settings still apply.
  GitHub CLI: keychain storage: Run `gh auth logout`, then `gh auth login`. gh stores the token in the system credential store unless you pass --insecure-storage, which writes hosts.yml.
  Docker: credential store: Run `docker logout <registry>`, set "credsStore" in ~/.docker/config.json (osxkeychain on macOS; secretservice or pass on Linux), then `docker login` again.
  Cloud CLIs: short-lived credentials: Prefer logins that issue short-lived tokens: `aws configure sso` and `aws sso login`, `gcloud auth login` (and application-default credentials only when needed), and `az login` with short sessions.
  Shell history: Keep secrets out of history: in zsh add `setopt HIST_IGNORE_SPACE` to ~/.zshrc, in bash add `HISTCONTROL=ignorespace` to ~/.bashrc, then start a command with a space to keep it out. Close other open shells after cleaning: a running shell can write its in-memory history back to the file.
  pip builds: Building a source distribution runs its code. `only-binary = :all:` in pip.conf refuses source builds, but packages without wheels will then fail to install.
  uv cooldown per project: Add `exclude-newer = "1 week"` under [tool.uv] in a project's pyproject.toml instead of a user-level setting. uv records the computed cutoff in that project's uv.lock and moves it only on `uv lock --upgrade` or `--refresh`, so other projects and existing lockfiles are unaffected.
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

Dry run: nothing was changed. Apply with `honeyjar harden --apply` (choose actions with `--only` and their IDs or numbers, e.g. `--only npm-config,perm:~/.ssh`).
```

## Vault

`honeyjar vault` keeps named secrets in the OS keychain under the service
`honeyjar`. A secret is read from a hidden prompt (asked twice) or from stdin,
never from the command line, and goes to `/usr/bin/security` or `secret-tool`
on stdin only.

```sh
honeyjar vault store npm                 # hidden prompt
pbpaste | honeyjar vault store openai-api-key
honeyjar vault store npm --replace       # overwrite an existing item
honeyjar vault list                      # names, created dates and variable names; never values
honeyjar vault rm npm
```

`list` reads a small index at `~/.honeyjar/vault.json` (names and dates
only), so it never touches a secret. On macOS, every item is created so that
no application is trusted to read it: each read opens a keychain
confirmation dialog, so malware cannot read it silently with
`security find-generic-password -w`. Choosing **Always Allow** in that dialog
removes the protection for that program. On Linux, the Secret Service gives
the value to any process of yours while the keyring is unlocked. See
[SECURITY.md](SECURITY.md#keychain-items-and-access-control).

## Exec

`honeyjar exec` runs one command with vault secrets set in that command's
environment only. It prints nothing and writes nothing; honeyjar's own
environment and your shell are unchanged.

```sh
honeyjar exec --secret npm=NPM_TOKEN -- npm publish
honeyjar exec --secret pypi=TWINE_PASSWORD -- twine upload dist/*
honeyjar exec --secret openai-api-key -- my-script   # variable defaults to OPENAI_API_KEY
```

`--secret` can be repeated. The exit code is the command's own (127 if it is
not found, 2 if a secret is missing). Everything the command starts sees the
variable too, including install scripts, so use it for specific commands
such as `npm publish`, not for `npm install` or a whole shell session.

## Tripwire

`honeyjar tripwire` plants decoy credentials where credential stealers look,
and alerts you when something reads them. Nothing legitimate has a reason to
open a decoy, so an alert means: assume your real credentials were read too,
and rotate them.

- **Decoys:** an extra AWS profile in `~/.aws/credentials`, a token for an
  unused npm scope in `~/.npmrc`, a GitHub-token file in
  `~/.config/release-bot/`, and a production-looking `.env` in a new project
  folder. They have real token shapes but are provably fake: each carries a
  tag only your machine can verify, and the GitHub-style ones fail GitHub's
  checksum. Values are generated at run time; the registry in
  `~/.honeyjar/tripwire/` keeps only fingerprints.
- **Safe for real tools:** the AWS CLI uses a named profile only when asked,
  npm sends a scope's token only to that scope's registry (on a `.internal`
  host that never resolves), and no tool reads the decoy folders.
- **Planting and removing** use harden's machinery: dry run by default,
  `--apply` asks per decoy, existing files are backed up encrypted, and
  `tripwire remove --apply` restores them.
- **Detection:** on Linux, `tripwire watch` gets live inotify events (also as
  a systemd user service). On macOS, `tripwire monitor` gives live alerts
  that name the reading process, through Apple's `eslogger` (Endpoint
  Security); it needs two small root daemons, which you install yourself
  from the printed steps, and Full Disk Access for `/usr/bin/eslogger`.
  Without it, `tripwire check` compares access times against values it
  sets and reports reads since the last check; run it regularly (it exits
  1 on a read). The AWS and npm decoys share a file with real settings, so
  they are bait rather than watched; put a
  [canarytokens.org](https://canarytokens.org) AWS key there with
  `--canary-aws` to be emailed when it is used.
- **Alerts:** a desktop notification plus an append-only log in
  `~/.honeyjar/tripwire/alerts.log`. On macOS the alert names the process's
  path, pid, code-signing ID (or "unsigned") and parent. Known indexers
  and backup tools are logged but not alerted: on macOS by Apple signing ID,
  on Linux by process name.
- **honeyjar never trips its own wires:** `scan`, `harden` and `report` skip
  decoys without opening them.

Demo on a copy of the fixture home. The AWS and npm decoys are left out here
because adding them backs up existing files, which needs the keychain:

```text
$ honeyjar tripwire plant --home fake_home
Decoys to plant
  1  aws-profile:backup-admin
     File       ~/.aws/credentials
     Change     add profile [backup-admin]
     Detection  bait only: shares a file with real settings
     Why        AWS keys are the first thing credential stealers try. The AWS CLI uses a named profile only when asked for it.
  2  npm-scope:@billing-internal
     File       ~/.npmrc
     Change     add registry and token for the unused scope @billing-internal
     Detection  bait only: shares a file with real settings
     Why        npm tokens let a worm publish poisoned versions of your packages. Packages in @billing-internal would install from https://npm.billing.internal/, which does not exist.
  3  token-file:~/.config/release-bot/token
     File       ~/.config/release-bot/token
     Change     create a GitHub-token file
     Detection  watched
     Why        harvesters grep config folders for ghp_ tokens. No real tool uses this folder.
  4  dotenv:~/projects/legacy-billing-api/.env
     File       ~/projects/legacy-billing-api/.env
     Change     create a production .env in a new project folder
     Detection  watched
     Why        harvesters search home folders for .env files. Tools that search parent folders for .env never look in a sibling folder.

Dry run: nothing was planted. Plant with `honeyjar tripwire plant --apply`; choose kinds with `--only aws,npm,token-file,dotenv`.

$ honeyjar tripwire plant --home fake_home --only token-file,dotenv --apply
  planted token-file:~/.config/release-bot/token
  planted dotenv:~/projects/legacy-billing-api/.env
Planted 2 decoy(s) in run 20261130T220701Z. See them with `honeyjar tripwire status`, try the alert with `honeyjar tripwire test`, and remove them with `honeyjar tripwire remove --apply`.

$ honeyjar tripwire test --home fake_home --no-notify
Detection: access times
simulated worm: read 2 files, found 4 credential-shaped strings
  alert  token-file:~/.config/release-bot/token
  alert  dotenv:~/projects/legacy-billing-api/.env
Test passed: one alert per decoy read.

$ cat fake_home/projects/legacy-billing-api/.env > /dev/null   # something reads a decoy

$ honeyjar tripwire check --home fake_home --no-notify
  2026-11-30 22:07:01 UTC  dotenv:~/projects/legacy-billing-api/.env read since the last check (access time)
A decoy was touched. If it was not you, assume your real credentials were read too: rotate them, starting with the ones in the same places (docs/tripwire.md).

$ honeyjar tripwire status --home fake_home
ID                                          Planted (UTC)         Detection   State
─────────────────────────────────────────────────────────────────────────────────────
token-file:~/.config/release-bot/token      2026-11-30 22:07:01   watched     present
dotenv:~/projects/legacy-billing-api/.env   2026-11-30 22:07:01   watched     present

Detection: run `honeyjar tripwire check` to report reads since the last check (access times; see docs/tripwire.md for its limits).

Recent alerts
  2026-11-30 22:07:01 UTC  token-file:~/.config/release-bot/token read since the last check (access time) [test]
  2026-11-30 22:07:01 UTC  dotenv:~/projects/legacy-billing-api/.env read since the last check (access time) [test]
  2026-11-30 22:07:01 UTC  dotenv:~/projects/legacy-billing-api/.env read since the last check (access time)

$ honeyjar tripwire remove --home fake_home --apply
  token-file:~/.config/release-bot/token
  dotenv:~/projects/legacy-billing-api/.env
  removed token-file:~/.config/release-bot/token
  removed dotenv:~/projects/legacy-billing-api/.env
```

Live monitoring on macOS. Its launchd agent runs honeyjar installed as a
tool, never a checkout: launchd may not start programs in `~/Desktop`,
`~/Documents` or `~/Downloads` (they fail with exit 126), and `install`
stops with these instructions until there is one:

```sh
uv tool install .                            # from your checkout (or: pipx install .), not --editable
honeyjar tripwire monitor install            # dry run: your files, root files, numbered steps
honeyjar tripwire monitor install --apply    # write your files, then run the printed steps
honeyjar tripwire monitor status             # daemons, agent, Full Disk Access, decoy list
honeyjar tripwire monitor uninstall --apply  # remove your files; prints the root steps
```

`eslogger` runs as its own root daemon and streams every file open on the
Mac into a root-only pipe. A second root daemon, one standard-library
Python file run by Apple's `/usr/bin/python3`, keeps only the lines that
name a decoy, in a log only you can read. It never opens a decoy and
parses nothing. Your agent parses those lines, skips benign readers and
alerts. honeyjar never runs `sudo` or `launchctl` itself. `monitor status`
explains launchd's exit codes in plain words and shows how old the
filter's counts are.

Live monitoring works on macOS 26.6.2: a `cat` of the token decoy raised a
notification within about a second, naming the process, its signing ID
and its parent shell.

<img alt="Three macOS notifications titled 'honeyjar: decoy credential touched', each saying token-file:~/.config/release-bot/token was read by cat, with its pid and the signing ID com.apple.cat, and 'Rotate your real credentials.'" src="docs/images/tripwire-notification.png" width="420">

- **No lost alerts:** reads made while the agent was stopped are alerted
  when it starts, from the filter's log.
- **Background activity:** installing shows a macOS notice like "App
  Background Activity: honeyjar can run in the background". That is the
  launchd jobs, and it is expected; switching honeyjar off in System
  Settings > General > Login Items & Extensions stops live monitoring.
- **Cost:** during normal desktop use, about 190 events a second, with
  eslogger at about 0.1% CPU and 4.5 MB and the filter at about 0.0% CPU
  and 12 MB.

The design, permissions, privacy, overhead, and what is still unverified
are in [docs/tripwire.md](docs/tripwire.md#macos-tripwire-monitor-endpoint-security-live).

`tripwire test` runs a harmless simulated worm: a child Python process that
reads the watched decoys and prints only counts (no network, no writes),
then checks that exactly one alert fired per decoy. How detection works on
each OS, its limits, false alarms and canary tokens:
[docs/tripwire.md](docs/tripwire.md).

## Troubleshooting

### `uv run` fails after `honeyjar harden`

If you opted in to the user-level uv cooldown (`exclude-newer` in
`~/.config/uv/uv.toml`), uv can fail to resolve a project whose lockfile
already has newer packages, including this repository. The messages look like
"Resolving despite existing lockfile: Global exclude-newer cutoff set" and
"… was published after the exclude newer time". Because `uv run honeyjar undo`
goes through uv too, undo the run without it:

```sh
.venv/bin/honeyjar undo --list            # from a checkout: the venv script does not need uv
.venv/bin/honeyjar undo <run-id>
uv run --no-config honeyjar undo <run-id> # or: skip uv's persistent configuration for one command
```

- `--no-config` "disables the discovery of any persistent configuration"
  ([uv docs](https://docs.astral.sh/uv/concepts/configuration-files/)).
- If honeyjar is installed with pipx (`pipx install .` from a checkout), plain
  `honeyjar undo <run-id>` works without uv.
- Avoid `uvx` here: it resolves through uv and reads the same user-level
  setting.
- As a last resort, edit the file yourself. A file honeyjar created starts
  with a comment saying so; delete it, then run `honeyjar undo` to record the
  run as undone. If honeyjar edited an existing `uv.toml`, remove the
  `exclude-newer` line or run `honeyjar undo --force` to restore the backup.

To keep a cooldown without this problem, set it per project
(`[tool.uv] exclude-newer = "1 week"` in `pyproject.toml`). For a project that
must ignore a user-level cutoff, use `exclude-newer = false`.

## Plan

1. **Foundations:** CLI skeleton, fixtures, redaction, CI, docs. *(done)*
2. **Scan:** detectors for each credential location, redacted findings. *(done)*
3. **Report:** scoring, snapshots, before/after, HTML and Markdown output. *(done)*
4. **Harden:** permissions, package-manager settings and shell history with dry run, encrypted backups and undo; the vault, `exec`, and migrations of plaintext tokens into the OS keychain. *(done)*
5. **Tripwire:** decoy credentials with local read alerts: inotify on Linux, access-time checks on macOS, bring-your-own canary tokens. *(done)*
   - **5b. macOS live monitoring:** Endpoint Security through `eslogger`, with the reading process identified. *(done: works on macOS 26.6.2)*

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
