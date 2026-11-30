# Hardening

`honeyjar harden` turns scan findings into a numbered plan of changes. By
default it is a **dry run**: it prints the plan and changes nothing.

```sh
honeyjar harden                    # dry run: print the plan
honeyjar harden --apply            # ask before each action: [y]es/[n]o/[a]ll/[q]uit
honeyjar harden --apply --only npm-config,perm:~/.ssh   # choose actions by ID
honeyjar harden --apply --only 1,3-5                    # or by number, as a convenience
honeyjar harden --apply --only uv-config                # opt-in actions: by ID only
honeyjar undo                      # restore the latest run
honeyjar undo <run-id> [--force]   # a specific run (ID or unique prefix)
honeyjar undo --list               # list runs; offers to delete runs older than 30 days
```

Every plan row shows the file, the change, why, and whether it is reversible
(every action is). Things that need a login, a key rotation or a human decision
are listed separately under **Advice (not automated)** and are never done for
you.

Settings and permissions that already meet honeyjar's target are listed under
**Already in place**, so nothing disappears from the plan without explanation.
For example: "npm-config: ignore-scripts already enabled in ~/.npmrc" or
"perm:~/.ssh: already 700". Credential files that are already private are
summarised in one line. Settings left out because the installed version
cannot use them appear as upgrade advice instead.

On a terminal wide enough to show every ID and path on one line, the plan is
a table. On a narrower one, each action is a block with its ID and then
File, Change, Why, Reversible and Status on separate lines, so a path is never
split across lines. With `q`, honeyjar stops asking and applies only the actions already
answered `y`.

Every action has a stable ID that does not change when other actions come or
go. Numbers are only positions in the current plan, so prefer IDs in
scripts and notes.

| Action | ID |
| --- | --- |
| Permission fix | `perm:<path>`, e.g. `perm:~/.ssh` |
| Package-manager settings | `<tool>-config`: `npm-config`, `pnpm-config`, `yarn-config`, `bun-config`, `pip-config`, `uv-config` |
| Shell history | `history:<path>`, e.g. `history:~/.zsh_history` |
| Move secrets into the vault | `migrate:npm`, `migrate:pypi`, `migrate:git-credentials`, `migrate:ai-config:<path>` (shell startup files; AI tool JSON configs are opt-in) |

The plan shows each ID. Each confirmation prompt names it with its number,
e.g. `Apply npm-config (~/.npmrc) (#4): …`, and so do the results.

When `--only` leaves actions out, or the plan has opt-in actions, a
**Status** column shows each row as `selected`, `skipped (not selected)` or
`opt-in: add with --only <ID>`. Opt-in actions are never applied by
`--apply` alone, by `a` (all), or by a number range. They run only when you
name them by ID. A bare number that points at one is an error that tells
you its ID, so a plan that shifted cannot apply one by accident.

After `--apply`, honeyjar saves a snapshot of the state before and after the
run (as `scan --save` does) and prints the score change. Package-manager
settings reduce future risk but do not remove existing credentials. When no
finding was fixed, added or changed risk, honeyjar says the score stays the
same and why, rather than printing an unchanged score as if nothing had
happened. See [scoring.md](scoring.md#what-the-score-does-not-measure).

## Actions

### 1. Permissions

| What | Change |
| --- | --- |
| Credential folders that exist: `~/.ssh`, `~/.aws`, `~/.docker`, `~/.kube`, `~/.honeyjar`, `~/.gnupg`, `~/.azure`, `~/.config/gh`, `~/.config/gcloud` | `chmod 700` if the group or others have any access |
| Files with scan findings, inside the home | `chmod 600` if the group or others have any access |

- **Why:** other local users and services running under other accounts can
  read world- or group-readable credentials.
- **Risk:** low. Something that relies on group access, such as a shared
  deploy key read by another account, stops working.
- **Undo:** the original mode is recorded and restored. No content backup is
  needed.

### 2. Package-manager safety settings

honeyjar handles each tool one of three ways:

- **Configured** (its per-user config file exists): honeyjar edits that file.
- **Installed but not configured** (its command is on `PATH`, no config file):
  honeyjar plans to create the per-user file with only the safety settings
  and a comment saying honeyjar created it. The plan marks the row
  "creates file", and `honeyjar undo` deletes the file again, along with any
  folders created for it if they are still empty. The commands looked up are
  `npm`, `pnpm`, `yarn`, `bun`, `pip3` or `pip`, and `uv`.
- **Not installed:** skipped.

Values that are already as safe or stricter are left alone. An absolute
cooldown date you set yourself (pip, uv) is kept. The cooldown is 7 days.

New files are created in the first location in the table below. For pnpm,
that is the macOS or Linux path, depending on the system honeyjar runs on.
For pip on macOS, it is `~/Library/Application Support/pip/pip.conf` only if
that folder already exists, as pip itself decides. For Bun, honeyjar uses
`~/.bunfig.toml`; if you set `XDG_CONFIG_HOME`, Bun reads
`$XDG_CONFIG_HOME/.bunfig.toml` instead, so move the file there.

| Tool | File | Setting honeyjar ensures | Effect |
| --- | --- | --- | --- |
| npm | `~/.npmrc` | `ignore-scripts=true`, `min-release-age=7` (days) | No lifecycle scripts on install; only versions published at least 7 days ago |
| pnpm | `~/Library/Preferences/pnpm/config.yaml` (macOS) or `~/.config/pnpm/config.yaml` (Linux) | `minimumReleaseAge: 10080` (minutes); `dangerouslyAllowAllBuilds: false` if it was `true` | 7-day cooldown; dependency build scripts stay opt-in (pnpm's default) |
| Yarn (Berry) | `~/.yarnrc.yml` | `enableScripts: false` if it was `true`; `npmMinimalAgeGate: "1w"` if unset | Third-party postinstall scripts stay off (Yarn's default); 1-week cooldown |
| Bun | `~/.bunfig.toml` | `[install] minimumReleaseAge = 604800` (seconds) | 7-day cooldown; Bun already runs dependency lifecycle scripts only for trusted packages |
| pip | `~/.config/pip/pip.conf`, `~/Library/Application Support/pip/pip.conf` or `~/.pip/pip.conf` (first that exists) | `[global] uploaded-prior-to = P7D` | Only files uploaded at least 7 days ago |
| uv | `~/.config/uv/uv.toml` | `exclude-newer = "1 week"` if unset. **Opt-in only**, see below | Only files uploaded at least a week ago, in every uv project |

- **Why:** compromised package versions are usually caught and removed within
  hours or days, so a cooldown skips the window when a poisoned release is
  live. Install scripts are how a malicious package runs code on
  `npm install`.
- **Risk:**
  - `ignore-scripts` breaks packages that need a build step (for example
    native modules built with node-gyp) until you allow or run it.
  - A cooldown delays urgent security fixes by the same period; each tool has
    an exclude list for exceptions.
  - Older tool versions may not know the setting. Yarn before 4.10 rejects
    unknown settings, so check `yarn --version` before applying. This matters most
    when honeyjar creates `~/.yarnrc.yml` for an installed Yarn: every Yarn project
    under your home reads it. Yarn 1 (classic) ignores `.yarnrc.yml`.
- **Undo:** a file honeyjar created is deleted. It is kept if you edited it
  since, unless you pass `--force`. An edited file is restored byte for byte from its encrypted
  backup.
- **Format:**
  - INI files are edited line by line.
  - YAML is edited with ruamel.yaml in round-trip mode, and TOML with tomlkit.
  - Comments, ordering and quoting are kept.
- **Not automated (listed as advice):** pip's `only-binary = :all:` and uv's
  `no-build = true` stop source builds from running code. They also break
  packages that have no wheels, so they are left to you.

#### Version checks

For each installed tool, honeyjar reads its version and leaves out settings
that version does not support. Each one left out becomes an advice item:
"Upgrade <tool> to X to enable <setting>".

| Tool | Requirement | Source |
| --- | --- | --- |
| npm | `min-release-age`: npm 11.10.0 | [npm changelog](https://github.com/npm/cli/blob/latest/CHANGELOG.md), 11.10.0: "add min-release-age" |
| pip | relative `uploaded-prior-to` (`P7D`): pip 26.1 | [pip news](https://pip.pypa.io/en/stable/news/), 26.1: "Allow `--uploaded-prior-to` to accept a duration in days" |
| uv | relative `exclude-newer` (`1 week`): uv 0.9.17 | [uv 0.9.x changelog](https://github.com/astral-sh/uv/blob/main/changelogs/0.9.x.md): "Add support for relative durations in `exclude-newer`" |
| Bun | `minimumReleaseAge`: Bun 1.3.0 | [Bun 1.3 release post](https://bun.com/blog/bun-v1.3), "Minimum release age" |
| pnpm | global `config.yaml`: pnpm 11 | Secondary sources only; no official release note found. With older pnpm, honeyjar leaves pnpm alone and suggests `pnpm config set minimumReleaseAge 10080 --location=user` |
| Yarn | not checked | honeyjar never runs `yarn`: with Corepack, `yarn --version` can download Yarn. The plan warns that Yarn before 4.10 rejects `npmMinimalAgeGate` (secondary source) |

How the check runs:

- Every install is checked: each folder on `PATH` plus `/usr/local/bin`,
  `/opt/homebrew/bin` and `/usr/bin`, with symlinks to the same binary counted
  once. All installs of a tool read the same user config, so settings follow
  the **oldest** version found. The plan lists the installs and their versions
  as advice, e.g. "pip installs found: /usr/bin/pip3 21.2.4;
  /opt/homebrew/bin/pip3 26.0.1".
- On macOS, `/usr/bin/pip3` is Apple's stub. It is checked only when
  `xcode-select -p` reports installed developer tools, because otherwise
  running it opens an install dialog.
- `<tool> --version` is run by absolute path, with stdin closed and a
  3-second timeout. Output that mixes warnings with the version is read from
  the line that holds only the version.
- It runs in its own process group, and the whole group is killed on
  timeout, so a stuck child process cannot keep honeyjar waiting.
- `COREPACK_ENABLE_NETWORK=0` is set, so a Corepack shim for npm or pnpm cannot
  download anything.
- If an install reports no version, the settings that need a minimum version
  are left out and the advice says so. Settings with no minimum still apply,
  so npm 10 still gets `ignore-scripts=true`; only the cooldown becomes
  "Upgrade npm to 11.10.0 to enable min-release-age".
- Tools that are only configured, not on `PATH`, are not checked.

#### uv: why the user-level cooldown is opt-in

A user-level `exclude-newer` in `~/.config/uv/uv.toml` applies to every uv
project on the machine. A real-machine run showed the cost. In a project whose
`uv.lock` already contained packages published after the cutoff, `uv run`
re-resolved against the cutoff ("Resolving despite existing lockfile: Global
exclude-newer cutoff set"). It then failed, because the project required
versions newer than the cutoff (`tomlkit>=0.15.3`).

What uv's documentation says
([resolution: dependency cooldowns](https://docs.astral.sh/uv/concepts/resolution/)):

- With a relative duration, "the timestamp is included in the lockfile. uv
  will not update the lockfile when the current time changes, instead, uv will
  update the timestamp when a new resolution is performed, e.g., when
  `--upgrade` or `--refresh` is used."
- "To disable a global cutoff from a lower-priority configuration source, pass
  `--exclude-newer false`, set `UV_EXCLUDE_NEWER=false`, or set
  `exclude-newer = false` in a higher-priority configuration file."
- Project configuration takes precedence over the user-level file
  ([configuration files](https://docs.astral.sh/uv/concepts/configuration-files/)).
- The docs do not describe a setting that applies a cutoff to new resolutions
  only, nor the re-resolution of an existing lockfile shown above. That part
  is observed behaviour, not documented behaviour.

So honeyjar plans the user-level setting but marks it `opt-in`. It is applied
only if you select it by ID with `--only uv-config`, and its note explains
the risk. The
recommended alternative, listed as advice, is a per-project cooldown:

```toml
# pyproject.toml
[tool.uv]
exclude-newer = "1 week"
```

uv records the computed cutoff in that project's `uv.lock` and moves it only
on `uv lock --upgrade` or `--refresh`, so other projects and existing
lockfiles are unaffected. If you do opt in to the user-level setting and a
locked project breaks, either:

- add `exclude-newer = false` under `[tool.uv]` in that project, or
- run the command with `--exclude-newer false`.

#### Trade-offs and opting back in

The plan prints these notes under the table, next to the number of each
settings action.

**Install scripts.** Blocking them stops a malicious package from running
code on install. It also stops legitimate build steps: native modules built
with node-gyp, packages that download a binary in `postinstall`, and some
CLIs. These fail or install without their binary until you allow them.
Allow them per package, not globally.

**Release cooldown.** A 7-day minimum age skips the window in which most
poisoned releases are published and pulled. It also delays every new
release, including an urgent security fix, by the same 7 days. Exempt the
package that needs the fix, rather than turning the cooldown off.

| Tool | Allow a package's install scripts | Skip the cooldown for a package or one command |
| --- | --- | --- |
| npm | One install: `npm install --ignore-scripts=false`. One package after installing: `npm rebuild <pkg> --ignore-scripts=false`. One project: `ignore-scripts=false` in that project's `.npmrc` (project settings override `~/.npmrc`). | `min-release-age-exclude[]=<pkg or glob>` in `.npmrc` (repeat the line for more packages); npm 12 or later ([changelog](https://github.com/npm/cli/blob/latest/CHANGELOG.md), 12.0.0-pre.1). |
| pnpm | `pnpm approve-builds <pkg>`, which records `allowBuilds: { <pkg>: true }` in `pnpm-workspace.yaml` (pnpm 11; pnpm 10 used `onlyBuiltDependencies`). | `minimumReleaseAgeExclude: [<pkg>]` in `pnpm-workspace.yaml` or the global `config.yaml`; entries can be names, `@scope/*` patterns or exact versions. |
| Yarn | `"dependenciesMeta": { "<pkg>": { "built": true } }` in the root `package.json`. With `enableScripts: false` only packages marked `built: true` are built. | `npmPreapprovedPackages: [<pkg or glob>]` in the project's `.yarnrc.yml`. Yarn documents it as excluding packages from "all of the package gates". |
| Bun | `bun pm trust <pkg>`, or `"trustedDependencies": [...]` in `package.json`. Defining the list replaces Bun's built-in allow list. | `minimumReleaseAgeExcludes = ["<pkg>"]` under `[install]` (names or exact versions), or `bun install --minimum-release-age-excludes <pkg>` for one install. |
| pip | No install-script setting (see `only-binary` above). | No per-package exemption. For one command, pass `pip install --uploaded-prior-to <ISO date> <pkg>`; command-line options override pip.conf. `pip install --isolated ...` ignores all user configuration, including index settings. |
| uv | No install-script setting (see `no-build` above). | `exclude-newer-package = { <pkg> = false }` in `uv.toml` or `[tool.uv]`, or `--exclude-newer-package <pkg>=false` for one command. A project's own settings override the user `uv.toml`. |

Check the details against your installed version. Some of these come from
parts of the official pages that the review read only in summary: npm's
`min-release-age-exclude`, uv's `exclude-newer-package`, and Yarn's
statement that `npmPreapprovedPackages` covers the age gate.

### 3. Shell history

For `~/.bash_history`, `~/.zsh_history`, `~/.zhistory`, `~/.sh_history` and
`~/.local/share/fish/fish_history`, honeyjar removes only the lines in which
the scan detects a secret. A multi-line zsh or bash entry (trailing `\`) and a
fish entry with its indented metadata are removed whole. Every other byte is
kept.

- **Risk:** those history entries are gone. A shell that is still open can
  write its in-memory history back when it exits, so close other shells after
  cleaning.
- **Undo:** the original file is restored from its encrypted backup.
- **Advice (not automated):** keep future secrets out of history. In zsh use
  `setopt HIST_IGNORE_SPACE`, in bash `HISTCONTROL=ignorespace`, then start a
  sensitive command with a space. Better, pass secrets through files or
  environment variables instead of the command line.

### 4. Moving secrets into the vault

These actions take literal tokens out of files and put them in the
[vault](../README.md#vault) (the OS keychain, service `honeyjar`). Run the
commands that need a token with [`honeyjar exec`](../README.md#exec), which
sets it in that command's environment only.

Every migration follows the same order:

1. Re-read the file and work out what to move.
2. Store each secret, then read it back and compare. On macOS each read-back
   opens a keychain confirmation dialog, because vault items trust no
   application (see [SECURITY.md](../SECURITY.md#keychain-items-and-access-control)).
3. If storing or the read-back fails, remove the items stored so far and
   skip the action. The file is not touched.
4. Back up the original file (encrypted, like every other backup), then
   rewrite it atomically.

A vault item that already exists with the same value is reused (and not
removed by undo). One with a different value stops the action: remove or
rename it first.

| ID | What changes | Use it with |
| --- | --- | --- |
| `migrate:npm` | Each literal `//<registry>/:_authToken=` in `~/.npmrc` becomes `${NPM_TOKEN?}` (`${NPM_TOKEN_<HOST>?}` for other registries). Vault item `npm` (or `npm-<host>`). | `honeyjar exec --secret npm=NPM_TOKEN -- npm publish` |
| `migrate:pypi` | `password` lines leave `~/.pypirc`; usernames and repository URLs stay. Vault item `pypi` (or `pypi-<section>`). | `honeyjar exec --secret pypi=TWINE_PASSWORD -- twine upload dist/*`, or `--secret pypi=UV_PUBLISH_TOKEN -- uv publish` |
| `migrate:git-credentials` | Each URL in `~/.git-credentials` is stored with git's own keychain helper (`git-credential-osxkeychain` on macOS, `git-credential-libsecret` on Linux) and read back; `[credential] helper` in `~/.gitconfig` is set to that helper (replacing `store`); then `~/.git-credentials` is deleted. Planned only if the helper is installed, in git's exec path or next to `git`. | plain `git`; nothing else changes |
| `migrate:ai-config:<shell file>` | `export KEY=value` lines in `~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.bashrc`, `~/.bash_profile` and `~/.profile` become a comment naming the vault item and the `honeyjar exec` command. Lines that build the value with `$` or backticks are left alone. | `honeyjar exec --secret openai-api-key -- <command>` |
| `migrate:ai-config:<json file>` (opt-in) | `UPPER_SNAKE` keys with literal secrets in AI tool JSON configs. In `~/.claude.json` the value becomes `${KEY}`; elsewhere the entry is removed. | start the tool under `honeyjar exec` |

Trade-offs:

- **npm:** `${NPM_TOKEN?}` makes npm use an empty value when the variable is
  unset, rather than send the literal text `${NPM_TOKEN}` as a token. Plain
  installs from public registries keep working; anything that needs the
  token (publish, private registries) needs `honeyjar exec`. pnpm reads auth
  from `~/.npmrc` and expands `${NAME}`, but its handling of the `?` form is
  not documented.
- **PyPI:** twine reads `TWINE_PASSWORD` (and `TWINE_USERNAME`); uv publish
  reads `UV_PUBLISH_TOKEN`. Tools that only read `~/.pypirc` will ask for the
  password.
- **git:** items stored by git's helper trust that helper, so any program
  running as you can still get them with `git credential fill`, without a
  prompt. They are off disk, not out of reach. A tool that reads
  `~/.git-credentials` directly will stop finding them.
- **Shell startup files:** programs started from a new shell no longer get the
  key. Start the ones that need it with `honeyjar exec`.
- **AI tool configs (opt-in):** Claude Code documents `${VAR}` expansion for
  MCP server settings in `.mcp.json`; that it also applies in
  `~/.claude.json` is inferred, not documented. For the other tools,
  whether they read the key from their environment is not verified, so
  these actions run only when you name them by ID.

Undo restores the file byte for byte, recreates `~/.git-credentials`, and
removes the vault items and git helper entries that the run created.

Advice only (never automated):

- **GitHub CLI:** `gh auth logout`, then `gh auth login`. gh keeps the token
  in the system credential store unless you pass `--insecure-storage`.
- **Docker:** `docker logout <registry>`, set `"credsStore"` in
  `~/.docker/config.json` (`osxkeychain` on macOS; `secretservice` or `pass`
  on Linux), then `docker login` again.
- **Cloud CLIs:** prefer logins that issue short-lived credentials:
  `aws configure sso` / `aws sso login`, `gcloud auth login`, `az login`.

## How changes are made

- **Nothing without `--apply`.** The dry run does not write anything,
  except the fingerprint key that every honeyjar command creates on first use.
- **Atomic writes.** A changed file is written to a temporary file in the same
  folder, fsynced, given the original owner and permissions, renamed over the
  original, and the folder is fsynced. A crash leaves the old or the new
  file, never a mix.
- **Stale plans are refused.** Before editing, honeyjar checks that the file
  still has the content the plan was made from. Migrations instead re-read
  the file and move whatever literal secrets it holds at that moment, so
  `npm-config` and `migrate:npm` can both change `~/.npmrc` in one run.
- **Symlinks are never followed.** A symlinked config or credential file is
  reported as advice: make the change in the file it points to.
- **Ownership is kept.** honeyjar refuses to edit a file owned by another
  user. It changes only files inside the scanned home.
- **Idempotent.** A second run finds nothing to do and changes nothing.

## Backups and undo

Before changing a file's content, honeyjar backs it up into
`~/.honeyjar/backups/<run-id>/`:

| File | Content |
| --- | --- |
| `manifest.json` | Run ID, time, version, keychain backend, and per change: path (relative to home), action, original and new permissions, keyed hashes (HMAC-SHA256 with the fingerprint key) of the original and new content, and its state |
| `files/<n>.bin` | The original content, encrypted with AES-256-GCM. The ciphertext is bound to the run, entry and path, so a backup cannot be swapped onto another file |

- **The run key** is 256 random bits, created for each run and stored only in
  the OS keychain:
  - macOS: the login keychain, via `/usr/bin/security`. The item trusts no
    application (`-T ""`), so reading it, including by `honeyjar undo`,
    opens a confirmation dialog. Backups can hold migrated secrets, so the
    key gets the same protection as vault items;
  - Linux: the Secret Service (GNOME Keyring, KWallet), via `secret-tool`.
- **No secrets in process arguments.** The key is handed to these tools on
  stdin, never as a command-line argument, so it does not show up in `ps`.
  honeyjar reads the key back to confirm it was stored before backing anything
  up.
- **No keychain, no content changes.** honeyjar refuses actions that need a
  backup and says why. Permission changes need no backup and can still be
  applied.
- **Interrupted runs can be undone.** Each change is recorded as `pending`
  before the file is touched and `applied` afterwards.
- **Undo works in reverse order:**
  - It decrypts each backup, checks it against the recorded hash, and restores
    content and permissions byte for byte.
  - It refuses a file that changed since the run, unless you pass `--force`.
- **Retention.** `honeyjar undo --list` marks runs older than 30 days and
  offers to delete them, together with their keychain keys. After that they
  can no longer be undone.

## Sources

Official documentation, checked November 2026:

- npm: [config](https://docs.npmjs.com/cli/v11/using-npm/config/) (`ignore-scripts`,
  `min-release-age`, `before`) and [npmrc](https://docs.npmjs.com/cli/v11/configuring-npm/npmrc/)
  (per-user file `~/.npmrc`, INI format, `;`/`#` comments)
- pnpm: [configuring](https://pnpm.io/configuring) (global `config.yaml` locations;
  `.npmrc` is read only for auth and registry settings),
  [dependency resolution settings](https://pnpm.io/settings/dependency-resolution)
  (`minimumReleaseAge` in minutes, default 1440) and
  [build settings](https://pnpm.io/settings/build) (`allowBuilds`, `strictDepBuilds`,
  `dangerouslyAllowAllBuilds`)
- Yarn: [.yarnrc.yml settings](https://yarnpkg.com/configuration/yarnrc)
  (`enableScripts`, default `false`; `npmMinimalAgeGate`, duration such as `"1w"`)
- Bun: [bunfig.toml](https://bun.com/docs/runtime/bunfig) (global `$HOME/.bunfig.toml`;
  `[install] minimumReleaseAge` in seconds) and
  [lifecycle scripts](https://bun.com/docs/pm/lifecycle) (dependency scripts run only
  for trusted packages)
- pip: [pip install](https://pip.pypa.io/en/stable/cli/pip_install/) (`--uploaded-prior-to`
  accepts `P<n>D`; `--only-binary`) and [configuration](https://pip.pypa.io/en/stable/topics/configuration/)
  (per-user file locations, option-to-key mapping)
- uv: [settings](https://docs.astral.sh/uv/reference/settings/) (`exclude-newer` accepts
  friendly durations such as `1 week`; `no-build`) and
  [configuration files](https://docs.astral.sh/uv/concepts/configuration-files/)
  (`~/.config/uv/uv.toml`)
- Opting back in: [npm rebuild](https://docs.npmjs.com/cli/v11/commands/npm-rebuild/),
  [pnpm approve-builds](https://pnpm.io/cli/approve-builds),
  [Yarn manifest `dependenciesMeta`](https://yarnpkg.com/configuration/manifest),
  [bun pm trust](https://bun.com/docs/pm/cli/pm), [bun install](https://bun.com/docs/pm/cli/install)
  (`--minimum-release-age-excludes`), [pip general options](https://pip.pypa.io/en/stable/cli/pip/)
  (`--isolated`), [uv CLI reference](https://docs.astral.sh/uv/reference/cli/) and
  [uv resolution](https://docs.astral.sh/uv/concepts/resolution/) (`exclude-newer-package`)
- macOS `security(1)` man page: `-i` reads commands from stdin; `create-keychain -p`
  is documented as insecure, so honeyjar's tests send that password on stdin too;
  `add-generic-password -T ""` creates an item that trusts no application.
- Migrations: [npmrc](https://docs.npmjs.com/cli/v11/configuring-npm/npmrc/)
  (`${VAR}` and `${VAR?}` replacement), [twine](https://twine.readthedocs.io/en/stable/)
  (`TWINE_USERNAME`, `TWINE_PASSWORD`), [uv environment variables](https://docs.astral.sh/uv/reference/environment/)
  (`UV_PUBLISH_TOKEN`), [gitcredentials](https://git-scm.com/docs/gitcredentials) and
  [git credential](https://git-scm.com/docs/git-credential) (helper lookup; `get`,
  `store`, `erase` with attributes on stdin), [gh auth login](https://cli.github.com/manual/gh_auth_login)
  (`--insecure-storage`), [docker login](https://docs.docker.com/reference/cli/docker/login/)
  (`credsStore`), [Claude Code MCP](https://docs.claude.com/en/docs/claude-code/mcp)
  (environment variable expansion in `.mcp.json`).

Release notes for minimum versions: see the table under
[Version checks](#version-checks). For the two without an official release
note, the secondary sources are:

- Yarn 4.10 added `npmMinimalAgeGate`: [lilting.ch](https://lilting.ch/en/articles/pnpm-11-minimum-release-age-default-shai-hulud-defense)
- pnpm 11 reads the global `config.yaml`: [lilting.ch](https://lilting.ch/en/articles/pnpm-11-minimum-release-age-default-shai-hulud-defense)
