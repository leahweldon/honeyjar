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
honeyjar tripwire monitor install [--apply]  # live alerts with the process (macOS, eslogger)
honeyjar tripwire monitor status             # is live monitoring working?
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

### macOS: `tripwire monitor` (Endpoint Security, live)

`honeyjar tripwire monitor` gives macOS live alerts that name the process
that touched a decoy: its executable, pid, code-signing ID and team, parent
and responsible process. It uses Apple's `eslogger`, the Endpoint Security
(ES) client that ships with macOS 13 and later. The research behind it,
with sources, is in the next section.

```sh
honeyjar tripwire monitor install            # dry run: files, root steps, commands
honeyjar tripwire monitor install --apply    # write your files; then run the steps yourself
honeyjar tripwire monitor status             # daemons, agent, Full Disk Access, decoy list
honeyjar tripwire monitor uninstall [--apply]
```

**How it works.** Three launchd jobs, split so that only two small pieces
run as root and nothing parses events as root:

```text
eslogger (root daemon)  --all open/clone/copyfile/link/rename/unlink events-->  FIFO (root, 0600)
filter   (root daemon)  --only lines naming a decoy path-->  events.jsonl (yours, 0600)
monitor  (your agent)   --parse, match exactly, skip benign readers-->  alerts.log + notification
```

1. **eslogger daemon** (`honeyjar.tripwire.eslogger`, root):
   `/usr/bin/eslogger open clone copyfile link rename unlink`, writing to a
   FIFO. It is its own launchd job so that it is its own responsible process
   for Full Disk Access; if honeyjar started it from another process, that
   process would need Full Disk Access instead.
2. **Filter daemon** (`honeyjar.tripwire.esfilter`, root): a single
   standard-library Python file, installed root-owned in
   `/Library/Application Support/honeyjar/` and run by Apple's
   `/usr/bin/python3` (`-I -S -B`, so no user site-packages or environment).
   It reads the FIFO and a root-only list of decoy paths, and keeps a line
   only if it contains a decoy path as JSON would spell it. It does not parse
   events, never opens a decoy or any other file an event names, and writes
   kept lines to `events/events.jsonl`, owned by you with mode 0600, rotated
   to `events.jsonl.1` at 1 MiB. A heartbeat in `events/status.json` holds
   counters and the SHA-256 of the path list, never event content; it is
   written every 30 seconds, and within a second of a decoy match. It
   refuses a path list or output folder that is a symlink, not owned by
   root, or writable by others.
3. **Monitor agent** (`honeyjar.tripwire.monitor`, you): runs
   `honeyjar tripwire monitor run` from honeyjar installed as a tool (see
   below), which follows `events.jsonl` (remembering
   its position across restarts and rotation), parses each line, matches the
   target path to a decoy exactly, skips benign readers and alerts like
   `tripwire watch`. It looks up the parent's executable with `ps`; the
   parent may have exited by then.

It reports, per decoy: opened for reading (`open` with `FREAD`), opened for
writing only, copied without opening (`clone`, `copyfile`), hard-linked,
moved or deleted. It watches the whole-file decoys (`token-file`,
`dotenv`), like `tripwire watch`; the bait decoys share files that real
tools read all the time.

**honeyjar as a tool.** launchd cannot start programs in `~/Desktop`,
`~/Documents` or `~/Downloads`: macOS privacy protection (TCC) blocks
them, and the agent shows `spawn scheduled` with last exit 126. So the
agent never runs honeyjar from a checkout or its `.venv`. `monitor install`
looks for a tool install in uv's or pipx's command folder
(`UV_TOOL_BIN_DIR`, `PIPX_BIN_DIR` or `XDG_BIN_HOME` if set, then
`~/.local/bin`) and stops with install instructions if there is none, or if
that `honeyjar`, the Python it runs, or the source of an editable install
resolves into one of those folders. Install it from your checkout:

```sh
uv tool install .           # or: pipx install .   (not --editable)
~/.local/bin/honeyjar --version
honeyjar tripwire monitor install --apply   # the agent now runs ~/.local/bin/honeyjar
```

The tool is a copy: after pulling a new honeyjar, run
`uv tool install --reinstall .` (or `pipx install --force .`) and then the
install steps again.

**Installing.** `monitor install` prints what it writes, the root files the
steps create and the commands; `--apply` writes only your own files: copies
of the filter, path list and daemon definitions under
`~/.honeyjar/tripwire/monitor/` (mode 0600, with their SHA-256), and the
agent in `~/Library/LaunchAgents/`. honeyjar never runs `sudo` or
`launchctl` for you. The printed steps:

1. create `/Library/Application Support/honeyjar`, its `events` folder and
   `/Library/Logs/honeyjar`, owned by root;
2. install the filter (root-owned, 0644);
3. install the decoy path list (root-only, 0600);
4. install the two daemons in `/Library/LaunchDaemons`;
5. start the filter;
6. give `/usr/bin/eslogger` Full Disk Access (by hand, in System Settings);
7. start eslogger;
8. start the agent (as you, no sudo).

Steps 5, 7 and 8 stop the job first if it is loaded, so running all the
steps again (after upgrading honeyjar, for example) restarts everything
with the new files.

macOS announces new launchd jobs: expect a notice like "App Background
Activity: honeyjar can run in the background". That is these jobs, and it
is expected. They are listed in System Settings > General > Login Items &
Extensions under "Allow in the Background"; switching honeyjar off there
stops live monitoring.

The filter needs Apple's Command Line Tools for `/usr/bin/python3`; without
them `install` stops and says to run `xcode-select --install`.

After planting or removing decoys, run `monitor install --apply` again and
only step 3; the filter notices the new list within 30 seconds.
`monitor status` says when its copy is out of date (it compares the
SHA-256 in the heartbeat; it cannot read the root-only list).

**Status.** `monitor status` checks, without root: the installed files are
root-owned and match what this honeyjar version installs; the three jobs
are loaded and running (`launchctl print`); the filter's heartbeat is
recent; Full Disk Access; the decoy list; and that the agent's program
is a tool install launchd may start. Each problem comes with the command
or setting that fixes it (and, for a stopped job, its log), and the exit
code is 1 if any check fails.

A stopped job shows launchd's state and last exit code in plain words. The
common ones:

| Exit | Meaning |
| --- | --- |
| 1 | the program failed; its log says why |
| 2 | honeyjar stopped with an error, for example a missing setup step; its log says why |
| 64 | started with wrong arguments (`EX_USAGE`) |
| 77 | permission denied (`EX_NOPERM`) |
| 78 | launchd could not set the job up, often a missing or unreadable file (`EX_CONFIG`) |
| 126 | launchd found the program but was not allowed to run it; for a program in `~/Desktop`, `~/Documents` or `~/Downloads`, privacy protection blocks it |
| 127 | launchd could not find the program |

`spawn scheduled` means launchd will try again after its throttle
interval (10 seconds by default). A job stopped by a signal also shows it,
for example `last stopped by Killed: 9`.

The heartbeat line reads like `22,505 events read, 2 about decoys,
updated 4s ago`. The counts are as of that update: every 30 seconds, and
within a second of a decoy match, so a read shows up in the count about a
second later.

Full Disk Access is reported:

- **granted** when events are arriving;
- **missing** when eslogger's error log (`/Library/Logs/honeyjar/eslogger.log`)
  says Endpoint Security refused it (matched loosely: "not permitted",
  "TCC", "Full Disk Access"; the exact wording is unverified);
- **probably missing** when the filter has run for two minutes without a
  single event;
- **unknown** otherwise.

**Permissions.** Root for the two daemons, and Full Disk Access for
`/usr/bin/eslogger` (System Settings > Privacy & Security > Full Disk
Access: click +, press Cmd-Shift-G, type `/usr/bin/eslogger`). Nothing else
gets Full Disk Access: not Python, not a shell, not honeyjar. Granting it to
a bare command-line tool is reported unreliable on some macOS versions (see
the research notes below); on macOS 26.6.2 (25G83) it worked and stayed on.
If the switch does not stay on, live monitoring cannot work on that Mac and
`tripwire check` remains.

**Privacy.** eslogger sees every open on the Mac, by every user. That
stream passes only through the root-only FIFO and the filter's memory and
is not written to disk. (If launchd ever starts eslogger while the FIFO is
missing, it creates a regular file at that path; the filter replaces it
with the FIFO and restarts eslogger.) What reaches disk is the lines about
decoys, which hold the acting process's details (path, pid, signing,
parent, and the `stat` metadata of the files involved), readable only by
you. The root-only path list holds the decoy paths. eslogger's error log
in `/Library/Logs/honeyjar/` is created by launchd and capped at 256 KiB by
the filter, which never reads it; `monitor status` reads its last 8 KiB to
spot a Full Disk Access refusal, if launchd made it readable.

**Overhead.** Measured on one Mac (macOS 26.6.2, normal desktop use,
`top -l 2`): about 22,500 events in roughly two minutes (about 190 a
second); eslogger about 0.1% CPU and 4.5 MB of memory; the filter
(`/usr/bin/python3`, shown as "Python") about 0.0% CPU and 12 MB. That is
one machine and one sample. eslogger serialises every open on the system
to JSON, and the filter does a substring test per line, so cost scales
with how many files the Mac opens (builds, indexing and browsers open
many). If the filter falls behind, the
FIFO fills and eslogger blocks; Endpoint Security then drops events for
eslogger (the header's `global_seq_num` note), which honeyjar does not
detect. To see the cost on your Mac after installing:

```sh
top -l 2 -stats pid,command,cpu,mem -o cpu | grep -E 'eslogger|python3'
honeyjar tripwire monitor status   # "N events read" grows with the stream
```

**Limits.**

- Apple calls eslogger's output "NOT API": a macOS update can change it.
  honeyjar treats every field as optional and skips lines it cannot parse,
  so a format change shows as no alerts, not as a crash. `tripwire test`
  checks the access-time path; check live alerts after updates by reading a
  decoy yourself (`cat ~/.config/release-bot/token > /dev/null`) and looking
  at `tripwire status`.
- eslogger is notify-only: it reports a read, it cannot block it.
- Reads while the daemons or the agent are stopped: the filter keeps
  writing `events.jsonl` while the agent is down, and the agent alerts for
  those reads when it starts (seen on a real Mac: two reads made while the
  agent could not start were alerted once it did). Only the current log
  and one rotated 1 MiB file are kept, so a very long outage with many
  decoy events can lose the oldest. Nothing records reads while eslogger
  or the filter is down.
- Malware with root can stop the daemons, delete the log, or read files in
  ways it chooses; see the threat model below.
- One user: the daemons are installed for the user who ran `install`.

**Tried on a real Mac.** The tests use synthetic eslogger output and
never run eslogger, sudo or launchd. On macOS 26.6.2 (25G83), running the
printed steps by hand showed:

- `/usr/bin/eslogger` can be given Full Disk Access, keeps it, and
  connects (`monitor status`: "granted: events are arriving");
- launchd opens the FIFO as eslogger's `StandardOutPath`, and Apple's
  `/usr/bin/python3` runs the filter under launchd as root;
- two `cat ~/.config/release-bot/token` reads raised the filter's decoy
  count from 0 to 2;
- the cost under [Overhead](#macos-tripwire-monitor-endpoint-security-live)
  above;
- the first agent, run from a checkout's `.venv` in `~/Desktop`, could not
  start (exit 126). That led to the tool-install requirement above;
- with honeyjar installed as a tool, the agent runs and alerts end to end:
  a notification within about a second of `cat` reading the token decoy
  ("token-file:~/.config/release-bot/token was read by cat (pid 90494,
  com.apple.cat). Rotate your real credentials."), and in the alert log
  the access type, executable, signing ID, parent (`/bin/zsh`) and
  responsible process, so eslogger's JSON on macOS 26 matches what the
  parser expects for these fields;
- `monitor status` reported every check ok, with the heartbeat "updated 0s
  ago" right after a read;
- the two earlier reads, made while the agent could not start, were
  alerted when it started: no alert was lost;
- installing showed the "App Background Activity" notice described under
  Installing.

Still unverified:

- `signing_id` and `team_id` for unsigned or ad-hoc signed code, and
  events other than `open` (copies, links, moves and deletes) on a real
  Mac;
- the owner and mode launchd gives `eslogger.log`, and the wording of
  eslogger's errors.

Benign readers are matched by signing ID; the list and its rules are in
[False alarms](#false-alarms).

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

**Event volume and CPU cost.** Apple publishes no figures for `eslogger`.
Third-party notes call `open` "noisy" and speak of "thousands per minute"
on a normal Mac. One measurement here (macOS 26.6.2, normal desktop use,
all six events): about 190 a second, with eslogger at about 0.1% CPU; see
[Overhead](#macos-tripwire-monitor-endpoint-security-live). Clients that fall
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
  path) [M]. There is no API to request it [F]. It worked and stayed on
  under macOS 26.6.2 (25G83) here. **A known risk elsewhere:** developers
  report that a bare command-line tool cannot be selected,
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
what happened (opened, read, opened for writing, copied, hard-linked,
deleted, moved), the detection backend, and the process name, PID and
executable when known. With Endpoint Security it also has the signing ID
(empty for unsigned code, shown as "unsigned"), team ID, whether the
program is an Apple platform binary, and the parent and responsible
process IDs (and the parent's executable, when `ps` still finds it).
Nothing from a decoy's content is logged. A desktop notification goes out at the same time:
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

Other programs open files for good reasons. When the backend says which
process it was, reads by these are logged with the reason and do not
notify; `--include-benign` (on `watch` and `monitor run`) alerts on them
too. The list lives in one place,
[`src/honeyjar/tripwire/benign.py`](../src/honeyjar/tripwire/benign.py).

**macOS (Endpoint Security): by signing ID, never by name.** A read is
benign only when the process's code-signing ID is on this list **and** it
is an Apple platform binary or runs from a folder System Integrity
Protection keeps read-only (`/System`, `/usr/bin`, `/usr/sbin`,
`/usr/libexec`, `/bin`, `/sbin`, `/Library/Apple`). The second rule is
needed because any program can sign itself ad hoc with any signing ID.
IDs checked with `codesign -dv` on macOS 26.6:

| Reader | Signing IDs |
| --- | --- |
| Spotlight | `com.apple.mds`, `com.apple.mds_stores`, `com.apple.mdworker`, `com.apple.mdworker_shared`, `com.apple.mdbulkimport`, `com.apple.corespotlightd` |
| Time Machine | `com.apple.backupd`, `com.apple.backupd-helper` |
| iCloud and File Provider | `com.apple.bird`, `com.apple.cloudd`, `com.apple.fileproviderd` |
| Document versions | `com.apple.revisiond` |
| XProtect | `com.apple.XProtectFramework.XProtect`, `com.apple.XprotectFramework.AnalysisService` |
| Quick Look | `com.apple.QuickLookDaemon`, `com.apple.quicklook.ThumbnailsAgent` |

Editors, viewers and command-line tools are deliberately **not** on the
macOS list. Malware can run `cat` or `less` on a decoy and read the output,
and a malicious editor extension runs inside the editor under the editor's
signature, so a read by VS Code or Vim alerts. Third-party sync and backup
tools (Dropbox and others) are not listed either: their signing IDs and
team IDs were not verified. Expect alerts from them, and from any tool you
point at the decoy folders yourself.

**Linux (inotify): by process name**, because honeyjar only learns the
name from `/proc`: GNOME Tracker, KDE Baloo, `updatedb`/`plocate`, Déjà Dup,
duplicity, restic, Borg, rsync, rclone, Syncthing, Dropbox, Insync,
Nextcloud, ownCloud, MEGAsync, ClamAV, and the editors VS Code, Cursor,
Vim, Neovim, Emacs, nano, gedit, Kate, Sublime Text, `less` and `more`.
A name is easy to fake, so on Linux this list trades some detection for
fewer false alarms.

**Access-time checks** cannot tell readers apart, so with `tripwire check`
a Spotlight or backup read shows up as an alert. Whether Spotlight indexes
files in hidden folders such as `~/.config` is not documented. If one
decoy keeps firing at the same time of day, check your backup schedule
before assuming the worst.

## Threat model

Tripwires catch broad harvesting: worms and info-stealers that read every
credential file they know about, or search the home folder for `.env`
files and token patterns. They do not stop the theft; they tell you it
happened so you can rotate before the stolen credentials are used.

They do not catch:

- An attacker who reads only specific real files and never touches a decoy.
- Malware that recognises honeyjar's decoys (for example by reading the
  registry first, or by checking for the decoy names in this document).
- Reads while detection is off: `watch` or the monitor daemons not
  running, or no `check` since.
- Malware running as root, which can read files without changing access
  times, stop honeyjar's daemons, delete their log, or mute itself in
  Endpoint Security.
- Events Endpoint Security drops when eslogger or the filter falls behind
  (honeyjar does not detect drops), and changes to eslogger's output in a
  macOS update.

The monitor's root side is kept small on purpose: eslogger is Apple's,
and the filter is one standard-library file that root owns, run by Apple's
Python with user configuration ignored. It reads only its FIFO and its
path list, parses no event, and writes only into its own root-owned folder.
Other processes can shape event lines (through file names, for example),
but the filter only searches them for fixed byte strings and copies them. Code running as you
can still change the staged copies in `~/.honeyjar/tripwire/monitor/`
before you install them; `monitor install` prints their SHA-256 and
`monitor status` checks that the installed files match what honeyjar
would install.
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
