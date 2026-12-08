# Test fixtures

`fake_home/` is a fake developer home directory with credentials in the places
supply-chain malware looks for them. Every test that needs a home directory
uses a temporary copy of it (the `fake_home` pytest fixture). Tests never touch
the real home: an autouse fixture points `HOME` at an empty temp directory.

Rules for fixture values:

- Every secret starts with `FAKE-` and carries a unique 4-digit number.
- Values must not match the shape of real provider tokens (for example
  `ghp_` followed by 36 characters), so secret scanners and push protection
  never treat them as live. `tests/test_fixtures.py` enforces this.
- `.docker/config.json` stores `fake-dev:FAKE-docker-registry-password-0018`
  base64-encoded in its `auth` field, as Docker does.
- `projects/webapp/.env.example` holds placeholders only and is a negative case.
- `.bunfig.toml`, `.config/uv/uv.toml` and `.config/pnpm/config.yaml` hold no
  secrets. They give `honeyjar harden` package-manager settings to change, with
  comments that edits must keep.
- `projects/api/.env.local` references `${GITHUB_TOKEN}` instead of a literal:
  good practice, not a finding.
- The `fake_home` pytest fixture sets owner-only permissions on its copy, so
  expected risk levels do not depend on the checkout's umask.

`fake_home_manifest.json` lists every planted secret with the credential type
and risk level `honeyjar scan` must report, plus `identifiers`: `FAKE-` values
that are not secrets (AWS access key IDs, the SSH public key). When
you add or change a fixture secret, update the manifest; the fixture tests fail
otherwise.

`eslogger/events.jsonl` is synthetic `eslogger` output (JSON Lines) for the
macOS monitor tests, modelled on Apple's `es_message_t` header. It is not a
capture from a real Mac. `@HOME@` stands for the test's home directory. It
covers decoy reads, other paths, a near-miss path (`token.lock`), a Spotlight
read, clone, copyfile, link, a write-only open, a rename under
`/System/Volumes/Data`, an unlink, a truncated path, an exec, a line with
escaped slashes and a malformed (cut-off) line.
