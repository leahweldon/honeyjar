#!/usr/bin/env sh
# Build the README's example HTML report from the test fixture.
# Everything happens in OUTPUT_DIR; the real home is never touched.
#
#   scripts/demo-report.sh /tmp/honeyjar-demo
set -eu

out="${1:?usage: scripts/demo-report.sh OUTPUT_DIR}"
repo="$(cd "$(dirname "$0")/.." && pwd)"

# Work inside OUTPUT_DIR with a relative --home, so the report shows
# "fake_home" rather than an absolute path.
mkdir -p "$out"
cd "$out"
home=fake_home

honeyjar() { uv run --project "$repo" honeyjar "$@"; }
# scan exits 1 when it finds critical credentials; anything else is an error.
scan() { honeyjar scan --home "$home" --save >/dev/null || [ $? -eq 1 ]; }

rm -rf "$home"
cp -R "$repo/tests/fixtures/fake_home" "$home"
chmod -R go-rwx "$home"
scan

# Simulated clean-up between the two snapshots: clear npm, git and shell
# history, loosen one SSH key's permissions, and add one new .env secret.
rm "$home/.npmrc" "$home/.yarnrc.yml" "$home/.git-credentials" "$home/.netrc"
rm "$home/.zsh_history" "$home/.bash_history"
chmod 644 "$home/.ssh/id_ed25519"
printf 'SENTRY_AUTH_TOKEN=FAKE-demo-new-token-0001\n' > "$home/projects/api/.env.production"
chmod 600 "$home/projects/api/.env.production"
scan

honeyjar report --home "$home" --html report.html >/dev/null
