# Hardening

`honeyjar harden` turns scan findings into a numbered plan of changes. By
default it is a **dry run**: it prints the plan and changes nothing.

```sh
honeyjar harden                    # dry run: print the plan
honeyjar harden --apply            # ask before each action: [y]es/[n]o/[a]ll/[q]uit
honeyjar harden --apply --only 1,3-5
honeyjar undo                      # restore the latest run
honeyjar undo <run-id> [--force]   # a specific run (ID or unique prefix)
honeyjar undo --list               # list runs; offers to delete runs older than 30 days
```

Every plan row shows the file, the change, why, and whether it is reversible
(every action is). Things that need a login, a key rotation or a human decision
are listed separately under **Advice (not automated)** and are never done for
you. With `q`, honeyjar stops asking and applies only the actions already
answered `y`.

After `--apply`, honeyjar saves a snapshot of the state before and after the
run (as `scan --save` does) and prints the score change.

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
| uv | `~/.config/uv/uv.toml` | `exclude-newer = "1 week"` if unset | Only files uploaded at least a week ago |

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

Minimum versions (npm 11.10, Yarn 4.10, pip 26.1 for relative values, uv
0.9.17 for relative values) come from release notes and the secondary
sources below. The official pages do not state them.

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
| npm | One install: `npm install --ignore-scripts=false`. One package after installing: `npm rebuild <pkg> --ignore-scripts=false`. One project: `ignore-scripts=false` in that project's `.npmrc` (project settings override `~/.npmrc`). | `min-release-age-exclude[]=<pkg or glob>` in `.npmrc` (repeat the line for more packages). |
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

## How changes are made

- **Nothing without `--apply`.** The dry run does not write anything,
  except the fingerprint key that every honeyjar command creates on first use.
- **Atomic writes.** A changed file is written to a temporary file in the same
  folder, fsynced, given the original owner and permissions, renamed over the
  original, and the folder is fsynced. A crash leaves the old or the new
  file, never a mix.
- **Stale plans are refused.** Before editing, honeyjar checks that the file
  still has the content the plan was made from.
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
  - macOS: the login keychain, via `/usr/bin/security`;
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
  is documented as insecure, so honeyjar's tests send that password on stdin too.

Secondary sources for minimum versions:

- npm 11.10.0 added `min-release-age`: [Brandon Pugh](https://www.brandonpugh.com/til/node/package-version-cooldown/)
- Yarn 4.10 added `npmMinimalAgeGate`: [lilting.ch](https://lilting.ch/en/articles/pnpm-11-minimum-release-age-default-shai-hulud-defense)
- pip 26.1 added relative `uploaded-prior-to` values: [Seth Larson](https://sethmlarson.dev/pip-relative-dependency-cooldowns)
- uv 0.9.17 added relative `exclude-newer` values: [astral-sh/uv#16814](https://github.com/astral-sh/uv/pull/16814)
