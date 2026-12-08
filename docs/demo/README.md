# Demo GIF

`docs/images/demo.gif` is rendered from [`demo.tape`](demo.tape) with
[VHS](https://github.com/charmbracelet/vhs). It shows `scan --save`,
`report`, a `harden` dry run, `tripwire plant` and `tripwire test`.

## Regenerate it

```sh
brew install vhs            # or see VHS's README for Linux and Go installs
uv sync                     # the tape runs .venv/bin/honeyjar
vhs docs/demo/demo.tape     # from the repository root; writes docs/images/demo.gif
du -h docs/images/demo.gif  # keep it under 5 MB
```

If the GIF is too large, lower `Set Framerate` or `Set Height` in the tape,
or shorten a `Sleep`.

## What it touches

A hidden first step sources [`setup.sh`](setup.sh), which:

- copies `tests/fixtures/fake_home` (fake `FAKE-` secrets only) into a new
  temporary folder and makes it owner-only, like a real home;
- sets `HOME` to an empty folder there and `PATH` to that folder's `bin`
  (a link to the checkout's `honeyjar`) plus `/usr/bin:/bin`, so nothing in
  your home or its tool folders appears;
- sets the prompt to `$ ` and turns off shell history.

Every command passes `--home fake_home`, so output shows `fake_home` and
`~`-relative paths, never a real path or username. `harden` is a dry run.
`tripwire plant` plants only the two decoys that create new files; the AWS
and npm decoys would back up existing files, which uses the keychain.
`tripwire test` runs with `--no-notify`. A hidden last step deletes the
temporary folder.

Before committing a new GIF, watch it through for anything unexpected, such
as an install path that `harden` reports from a system folder.
