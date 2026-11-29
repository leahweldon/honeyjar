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

`fake_home_manifest.json` lists every planted secret (file, kind, value). When
you add or change a fixture secret, update the manifest; the fixture tests fail
otherwise.
