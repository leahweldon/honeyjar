# Sourced (hidden) by demo.tape from the repository root. Builds a throwaway
# demo folder: a copy of the fixture home, an empty HOME and a minimal PATH,
# so the recording never shows or touches your real home, keychain items or
# tools installed under it. No `set -e`: this runs in the interactive shell.

repo="$(pwd)"
if [ ! -x "$repo/.venv/bin/honeyjar" ] || [ ! -d "$repo/tests/fixtures/fake_home" ]; then
    echo "run from the repository root after \`uv sync\`" >&2
    return 1
fi
demo="$(mktemp -d "${TMPDIR:-/tmp}/honeyjar-demo.XXXXXX")"
mkdir -p "$demo/bin" "$demo/home"
ln -s "$repo/.venv/bin/honeyjar" "$demo/bin/honeyjar"
cp -R "$repo/tests/fixtures/fake_home" "$demo/fake_home"
chmod -R go-rwx "$demo/fake_home"

export HOME="$demo/home"
export PATH="$demo/bin:/usr/bin:/bin"
export HISTFILE=/dev/null
export PS1='$ '
unset HONEYJAR_HOME PROMPT_COMMAND
cd "$demo" || return 1

demo_cleanup() {
    cd "$repo" && rm -rf "$demo"
}
