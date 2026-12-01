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
