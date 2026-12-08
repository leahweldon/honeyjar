# Tripwire

`honeyjar tripwire` plants decoy credentials where credential-stealing
malware looks, and raises a local alert when something reads them. Nothing
legitimate on your machine has a reason to open a decoy, so a read is a
strong sign that something is harvesting credentials, and that your real
ones may have been read too.

```sh
honeyjar tripwire plant                      # dry run: show what would be planted
honeyjar tripwire plant --apply              # plant, asking before each decoy
honeyjar tripwire plant --apply --only token-file,dotenv
honeyjar tripwire plant --apply --canary-aws ~/Downloads/credentials
honeyjar tripwire status                     # decoys and recent alerts
honeyjar tripwire test                       # simulated worm: check that alerts fire
honeyjar tripwire check                      # reads since the last check (access times)
honeyjar tripwire watch                      # live alerts (Linux, inotify)
honeyjar tripwire service [--install]        # systemd user service for watch (Linux)
honeyjar tripwire remove [ID...] --apply     # remove decoys, restoring changed files
```

## Decoys

| Kind | Where | Detection |
| --- | --- | --- |
| `aws` | An extra profile, `[backup-admin]`, in `~/.aws/credentials` | Bait only |
| `npm` | A registry and token for an unused scope, `@billing-internal`, in `~/.npmrc` | Bait only |
| `token-file` | `~/.config/release-bot/token` with a GitHub-shaped token | Watched |
| `dotenv` | `~/projects/legacy-billing-api/.env` (next to your other projects) with a database URL, a Stripe key and AWS keys | Watched |

If a name is taken (a profile, a scope, a folder), honeyjar picks the next
one from a short list, so it never touches anything that is already there.

**Not breaking real tools.**

- The AWS CLI and SDKs use a named profile only when you ask for it
  (`--profile`, `AWS_PROFILE`), and the `[default]` profile is untouched.
- npm sends a scope's token only to that scope's registry. The decoy
  registry is on a `.internal` host, a name reserved for private networks
  that never resolves on the internet. If a project of yours ever depends on
  a package in the decoy scope, its install fails; remove the decoy with
  `honeyjar tripwire remove npm --apply`.
- No real tool uses `~/.config/release-bot`.
- Tools that look for `.env` in parent folders (python-dotenv's
  `find_dotenv`, for example) walk up from the current folder, so a `.env` in
  a sibling project folder is never loaded.

**Bait and watched decoys.** The `aws` and `npm` decoys share a file with
your real settings, which the AWS CLI and npm read every time they run.
Watching those files would raise an alert on every `npm install`, so they
are bait: they make a harvester's haul look real and waste its time, but do
not raise an alert on their own. Put a canarytokens.org key in the AWS slot
(below) to get an alert when it is used. The `token-file` and `dotenv`
decoys are whole files that only a harvester has a reason to open; those
are watched.

**What the values look like.** Every value is generated at run time, has
the shape of the real thing (`AKIA` + 16 characters, `ghp_` + 36,
`npm_` + 36, `sk_live_` + 24), and is provably not a real credential:

- Six characters of each value are an HMAC of the rest with this machine's
  fingerprint key (`~/.honeyjar/key`). honeyjar recognises its own decoys
  from that tag even without the registry; a real token matches by chance
  with odds of about 1 in a billion.
- GitHub tokens end in a six-character CRC32 checksum of the rest
  ([GitHub's token format](https://github.blog/2021-04-05-behind-githubs-new-authentication-token-formats/)).
  Decoy `ghp_` and `npm_` tokens get a checksum that does not match, so they
  can never be valid GitHub tokens. Whether npm checks this checksum is not
  documented.

**The registry.** `~/.honeyjar/tripwire/registry.json` (mode 0600) records
each decoy's ID, file, keyed fingerprints of its values and the backup run
that planted it. It never holds a value. Scans, `harden`, migrations and
`report` use it to skip decoy files without opening them, and to leave
decoy values out of findings and out of `migrate:npm`.

**Planting and removing** use the same machinery as `honeyjar harden`. A dry
run is the default; `--apply` asks before each decoy. A file that already
exists (`~/.aws/credentials`, `~/.npmrc`) is backed up, encrypted, before
the decoy is added. `honeyjar tripwire remove --apply` restores it byte for
byte. If you changed the file since (added a profile or an npm setting),
honeyjar cuts out only the decoy lines it recognises by fingerprint and
keeps your changes. A whole-file decoy that changed since it was planted is
deleted only with `--force`. `honeyjar undo` leaves tripwire runs alone,
and `honeyjar undo --list` keeps them until their decoys are removed.

## Bring your own canary

[Canarytokens](https://docs.canarytokens.org/guide/aws-keys-token) (a free
service by Thinkst) issues real AWS keys that do nothing except email you
when someone uses them. honeyjar makes no network calls, so it cannot
create one for you, but it can plant one:

1. On [canarytokens.org](https://canarytokens.org), choose **AWS Keys**,
   enter the email address that should receive alerts and a note to remind
   you where the token lives (for example "laptop ~/.aws/credentials").
2. Create the token, and save the AWS credentials it shows into a file
   (Canarytokens offers them as a download in the same format).
3. Run `honeyjar tripwire plant --canary-aws ~/Downloads/credentials`, check
   the plan, then add `--apply`. honeyjar adds the keys as a decoy profile
   in `~/.aws/credentials` and records only their fingerprints.
4. Delete the downloaded file.

Canarytokens alerts on use through the AWS API, not on reads, and its
documentation warns that alerts pass through AWS logging, which can take 2
to 30 minutes. A canary complements the watched decoys: it still alerts if
the harvester reads your files somewhere honeyjar cannot see, and then
tries the keys from its own machine.

## Detection

### Linux: `tripwire watch` (inotify)

`honeyjar tripwire watch` watches each decoy file with inotify, a kernel
API that reports when a watched file is opened (`IN_OPEN`) or read
(`IN_ACCESS`). It raises one alert per open; reads within the same open do
not add alerts. It also reports a decoy that is deleted or moved. It
re-reads the registry every few seconds, so newly planted and removed
decoys are picked up while it runs.

To keep it running, install the systemd user service:

```sh
honeyjar tripwire service --install
systemctl --user daemon-reload
systemctl --user enable --now honeyjar-tripwire.service
```

Limits, from [inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html):

- **No process.** inotify does not say which process caused an event.
  honeyjar then looks in `/proc/<pid>/fd` for a process (of your user) that
  still has the decoy open. A quick reader such as `cat` may be gone by
  then, and the alert says "an unknown process".
- **Memory-mapped reads** are not reported as `IN_ACCESS`. Opening the file
  to map it is still reported as `IN_OPEN`, which is what honeyjar alerts on.
- **The event queue can overflow**, losing events. honeyjar warns when it
  does.
- **Network file systems** do not report events made on other machines.
- **Only while it runs.** Reads while `watch` is stopped are not seen. Run
  `tripwire check` after a restart to catch reads in between (below).

### macOS (and Linux): `tripwire check` (access times)

macOS has no inotify. The ways to see file reads as they happen
(`fs_usage`, DTrace, the Endpoint Security framework) need root or an
entitlement that Apple grants to specific developers, and FSEvents reports
changes, not reads. honeyjar instead compares access times, so detection on
macOS is periodic, not live.

How APFS updates access times: unless a volume is mounted with
`strictatime`, APFS updates a file's access time on a read only if the
stored access time is earlier than its modification time
([Apple's APFS reference, as quoted by Eclectic Light](https://eclecticlight.co/2025/10/24/be-careful-when-interpreting-apfs-timestamps/);
[Mac Forensics](https://www.macforensics.app/en/artifacts/apfs-snapshots-timestamps)).
macOS mounts its Data volume without `strictatime`. So on a file read
recently, a second read changes nothing, and a fresh file may not register
a read at all.

honeyjar works with this rule rather than against it:

1. **Arm.** After planting, and after every check, honeyjar sets each
   decoy's access time to one minute before its modification time
   (`utime`; the file is not opened).
2. **Read.** The next read by anything moves the access time to the time of
   that read.
3. **Check.** `honeyjar tripwire check` compares each decoy's access time
   with the armed value, reports one read per decoy, and re-arms it.

Measured on macOS 26 (Darwin 25.6, APFS Data volume): after arming, a read
moved the access time and a second read did not; opening a file without
reading it, `stat` and listing its folder did not; a read through `mmap`
did. Linux's default `relatime` follows the same rule (plus a daily
update), so `check` works there too.

Limits:

- **After the fact.** A check tells you that a decoy was read since the
  last check, and when (the access time), but not by what. Run it often,
  for example hourly from launchd or cron; it exits with status 1 when it
  finds a read.
- **One read per check.** Further reads before the next check are not
  counted.
- **Mount options.** A volume mounted `noatime` never updates access times.
  `check` (and `status` on macOS) tests this in `~/.honeyjar/tripwire` and
  warns.
- **Anything that changes the access time** looks like a read, including
  `touch`, backup restores and copy tools that preserve times.

### macOS live monitoring: research notes on `eslogger`

These notes record what Apple documents about `eslogger` and Endpoint
Security (ES), checked on macOS 26.6 (build 25G83) with the macOS 26 SDK,
December 2026. **Unverified** marks what no Apple source confirms.

Sources:

- [M] `eslogger(1)` man page: `man eslogger` on macOS 26.6
  ([online copy](https://keith.github.io/xcode-man-pages/eslogger.1.html)).
- [H] The Endpoint Security headers in the macOS 26 SDK
  (`EndpointSecurity/ESMessage.h`, `ESClient.h`, `ESTypes.h`), the same text
  as Apple's [Endpoint Security reference](https://developer.apple.com/documentation/endpointsecurity).
- [F] Apple Developer Forums answers by Apple DTS engineers:
  [690476](https://developer.apple.com/forums/thread/690476) (2021),
  [756510](https://developer.apple.com/forums/thread/756510) (2024),
  [804548](https://developer.apple.com/forums/thread/804548) (2025–2026).
- [T] Third-party, not authoritative: Go structs modelling `eslogger` output in
  [tstromberg/esl](https://pkg.go.dev/github.com/tstromberg/esl/pkg/eslogger) (2023).

**What it is.** `/usr/bin/eslogger` is an ES client that Apple ships with
macOS 13 and later. It subscribes to the events named on its command line and
writes one JSON object per line to standard output [M]. It supports only
*notify* events, never *auth* events, so it can report an open but never
block one [M]. Apple says it "is NOT API in any sense": the output "may
change from release to release without warning" [M].

**Options.** `--format json` (the default and only format), `--list-events`,
and `--oslog` with `--oslog-subsystem` / `--oslog-category` to write to the
unified log instead of standard output [M]. There is no option to filter
events by process or by path [M]. To avoid feedback loops it drops events from
processes in its own process group [M].

**Output format.** JSON Lines, "modelled after `es_message_t`", with field
names, meaning and optionality following the C header [M]. Every line has a
`schema_version` (of the JSON form) and `version` (of the ES message);
schema stability across `schema_version` changes is not promised [M]. The
fields honeyjar needs, from `es_message_t`, `es_process_t`, `es_file_t` and
`es_event_open_t` [H], with their JSON names from [T]:

| Field | Meaning |
| --- | --- |
| `time` | Time of the event (`struct timespec` in C). The JSON text format is **unverified**; [T] reads it as an RFC 3339 string. |
| `event_type` | Number of the event type (`es_event_type_t`). |
| `process.executable.path` | Executable of the process that acted. |
| `process.audit_token.pid` | Its pid. There is no top-level `pid` [T]. |
| `process.ppid`, `process.parent_audit_token.pid` | Parent pid. The header recommends `parent_audit_token` (message version 4 and later) over `ppid` [H]. |
| `process.responsible_audit_token.pid` | The process responsible for it, such as the app that started a helper [H]. |
| `process.signing_id`, `process.team_id` | Code-signing identifier and team ID [H]. [T] types `team_id` as nullable. What appears for unsigned code is **unverified**. |
| `process.is_platform_binary` | Whether it is an Apple platform binary [H]. |
| `event.open.fflag` | Open flags as the kernel applies them: `FREAD` (`0x1`) and `FWRITE` (`0x2`), not `O_RDONLY` [H]. |
| `event.open.file.path`, `.path_truncated` | Target file. Paths over 16K are truncated, and with hard links the path given is one of several [H]. |

No real `open` line from macOS 26 has been captured for this research, so
the exact shape of the JSON (especially `time`, and `signing_id` for unsigned
code) is **unverified**. honeyjar's parser treats every field as optional.

**Events that cover reading a decoy.** `eslogger --list-events` on macOS 26.6
lists 104 notify events. For a decoy:

- `open`: every open, with `fflag`. Reading a file needs an open, and so does
  mapping it (`mmap` takes an open descriptor) [H].
- `clone` and `copyfile`: copy a file *without opening it* in the calling
  process (`clonefile(2)`, the `copyfile` syscall). `cp` on APFS can clone [H].
- `link`: a hard link gives the decoy a second path; opens through that path
  report either path ("undefined") [H].
- `rename` and `unlink`: the decoy is moved or deleted [H].
- Not needed: `stat`, `getattrlist`, `access`, `lookup` and `readdir` show
  metadata, not content. `close` follows an `open`. `read` events do not
  exist in ES.

**Filtering by target path.** Native ES clients can subscribe to only some
target paths: `es_mute_path` with `ES_MUTE_PATH_TYPE_TARGET_LITERAL` plus
`es_invert_muting(ES_MUTE_INVERSION_TYPE_TARGET_PATH)` (macOS 13), supported
for `open`, `mmap`, `rename`, `unlink`, `link` and others [H]. `eslogger` has
no option for it [M], so it streams the chosen events for **every** process
and file, and any filtering happens after it. A native client would avoid
that, but needs the `com.apple.developer.endpoint-security.client`
entitlement, which Apple grants per developer, and a signed binary.

**Event volume and CPU cost.** **Unverified.** Apple publishes no figures
for `eslogger`. Third-party notes call `open` "noisy" and speak of
"thousands per minute" on a normal Mac (not measured here). Clients that fall
behind lose events: `global_seq_num` jumps when the kernel drops events for
a client [H]. To measure on your own Mac (it prints counts, not content):

```sh
# Needs Full Disk Access for your terminal app. Prints only a time.
time (sudo eslogger open | head -n 20000 > /dev/null)   # 20,000 events / elapsed seconds
# in another window while it runs:
top -l 2 -stats pid,command,cpu -o cpu | grep eslogger
```

**Permissions.** From [M], [F] and [H]:

- `eslogger` must run as root [M].
- The *responsible process* needs **Full Disk Access** (TCC service
  `SystemPolicyAllFiles`) [M]. Run from a terminal, that is the terminal app.
  Run as a launch daemon, it is `eslogger` itself: "Running eslogger as a
  launch daemon requires eslogger itself to be authorized for Full Disk
  Access" [M]. A launch daemon is its own responsible code; launchd is not
  [F 756510].
- A child process inherits its parent's responsible process, so a daemon
  that *spawns* `eslogger` would need Full Disk Access for the parent
  (a shell or a Python interpreter, which would then pass it to every script
  it runs). honeyjar therefore runs `eslogger` as its own launch daemon.
  The inheritance rule is from [F]; Apple calls the exact algorithm
  undocumented and subject to change [F 756510].
- Without it, the client cannot connect:
  `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`, logged as "Caller lacks TCC
  authorization for Full Disk Access" [F 690476, 804548]. The exact text
  `eslogger` prints on standard error is **unverified**.
- Granting it: System Settings > Privacy & Security > Full Disk Access, add
  `/usr/bin/eslogger` (press Cmd-Shift-G in the file dialog to type the
  path) [M]. There is no API to request it [F]. **Unverified, and a known
  risk:** developers report that a bare command-line tool cannot be selected,
  or that its switch flips back off, on some macOS 15 and 26 releases
  (26.2 named), and Apple DTS calls an app bundle the supported way
  [F 804548]. If the grant does not stick on your Mac, live monitoring
  cannot work there; `tripwire check` still does.
- Managed Macs can grant it with an MDM Privacy Preferences Policy Control
  profile (`com.apple.TCC.configuration-profile-policy`,
  `SystemPolicyAllFiles`) [M].

### Fake events (tests)

The test suite drives the same alert path with a fake event source, and
runs the real inotify and access-time paths on Linux and macOS CI.

## Alerts

Each alert is a line in `~/.honeyjar/tripwire/alerts.log` (mode 0600,
opened append-only, one JSON object per line): the time, the decoy's ID,
what happened (opened, read, deleted, moved), the detection backend, and
the process name, PID and executable when known. Nothing from a decoy's
content is logged. A desktop notification goes out at the same time:
`osascript` on macOS, `notify-send` on Linux. `--no-notify` turns it off.
On Linux without `notify-send` (Debian and Ubuntu package it as
`libnotify-bin`), `tripwire watch`, `tripwire test` and `tripwire status`
start with a one-line warning saying so, and every alert is printed to the
terminal as well as written to the log.

`honeyjar tripwire status` lists the decoys (from file metadata only, so it
never opens them) and the 10 most recent alerts.

**If an alert fires and it was not you:** assume the real credentials in the
same places were read. Rotate them, starting with the files next to the
decoy that fired (for a `.env` decoy, your other `.env` files; for the
token file, your GitHub and package-registry tokens). Then look for what
read it: recently installed packages, editor extensions and new
background processes.

## False alarms

honeyjar never reads its own decoys: scans, `harden`, `report` and
`tripwire status` skip them by path, and the test suite checks this with an
`open()` spy, with access times and, on Linux, with inotify. `tripwire
remove` marks a decoy as being removed first, so a running `watch` ignores
the restore.

Other programs that open files for good reasons:

| Reader | Examples |
| --- | --- |
| Search indexers | Spotlight (`mds`, `mdworker`), GNOME Tracker, KDE Baloo, `updatedb` |
| Backups | Time Machine (`backupd`), Déjà Dup, restic, Borg, rsync |
| Sync | iCloud Drive (`bird`, `cloudd`), Dropbox, Nextcloud, Syncthing |
| Antivirus | XProtect, ClamAV |
| Editors and viewers | VS Code, Vim, Emacs, Quick Look, `less` |

When the backend reports the process (Linux, when honeyjar finds it in
`/proc`), reads by these programs are logged with the reason and do not
notify. `tripwire watch --include-benign` alerts on them too. Access-time
checks cannot tell readers apart, so on macOS a Spotlight or backup read
shows up as an alert. Whether Spotlight indexes files in hidden folders
such as `~/.config` is not documented. If one decoy keeps firing at the
same time of day, check your backup schedule before assuming the worst.

## Threat model

Tripwires catch broad harvesting: worms and info-stealers that read every
credential file they know about, or search the home folder for `.env`
files and token patterns. They do not stop the theft; they tell you it
happened so you can rotate before the stolen credentials are used.

They do not catch:

- An attacker who reads only specific real files and never touches a decoy.
- Malware that recognises honeyjar's decoys (for example by reading the
  registry first, or by checking for the decoy names in this document).
- Reads while detection is off: `watch` not running, or no `check` since.
- Malware running as root, which can read files without changing access
  times and can stop honeyjar.
- Anything that never reads files, such as malware that only reads
  environment variables.

See [THREAT_MODEL.md](../THREAT_MODEL.md) for the whole picture.

## `tripwire test`

`honeyjar tripwire test` checks that detection works end to end. It starts
a child Python process that does what a harvester does: it opens each
watched decoy, reads it, and counts credential-shaped strings. The child
runs in isolated mode (`python -I -S`) with no network code and writes
nothing; it prints only counts. honeyjar then collects alerts (inotify on
Linux, an access-time check elsewhere) and passes if there is exactly one
alert per decoy. Test alerts are marked `[test]` in the log, and so are
alerts from a running `tripwire watch` during the test.
