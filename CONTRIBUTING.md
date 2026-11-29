# Contributing

## Setup

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pre-commit install
```

## Checks

```sh
uv run ruff check .
uv run ruff format .
uv run mypy
uv run pytest
```

CI runs the same checks on Ubuntu and macOS. Pre-commit runs ruff and mypy on
commit and pytest on push. Coverage must stay at or above 90%.

## Ground rules

- **Never use real credentials or your real home directory.** Run the CLI with
  `--home tests/fixtures/fake_home` or a temp directory. Tests point `HOME` at
  an empty temp directory automatically and use the `fake_home` fixture.
- **Fixture secrets start with `FAKE-`** and must not match real token formats.
  Update `tests/fixtures/fake_home_manifest.json` when you add one. See
  `tests/fixtures/README.md`.
- **No network calls** in `src/honeyjar`. Tests fail if a networking module is
  imported or a socket is opened.
- **Redact everything.** Anything that may contain a secret goes through
  `honeyjar.redact` before it is printed or written.
- Keep comments short and technical.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`,
`fix:`, `docs:`, `test:`, `ci:`, `chore:`, `refactor:`. Keep commits small and
focused.

## Security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
