"""Moving file-based secrets into the vault (harden migrate:* actions)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar import keychain, migrations
from honeyjar.backup import list_runs
from honeyjar.cli import app
from honeyjar.migrations import (
    MigrationSkipped,
    Move,
    helper_name,
    migrate_json,
    migrate_npmrc,
    migrate_pypirc,
    migrate_shellrc,
    parse_git_credentials,
    store_moves,
    use_helper_in_gitconfig,
)
from honeyjar.vault import Vault

runner = CliRunner()

NPM = "FAKE-npm-token-migrate-0001"
PYPI = "FAKE-pypi-token-migrate-0002"
OPENAI = "FAKE-openai-key-migrate-0003"
GIT = "FAKE-git-token-migrate-0004"
ANTHROPIC = "FAKE-anthropic-key-migrate-0005"
SECRETS = (NPM, PYPI, OPENAI, GIT, ANTHROPIC)

FILES = {
    ".npmrc": f"registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken={NPM}\n",
    ".pypirc": f"[pypi]\nusername = __token__\npassword = {PYPI}\n",
    ".zshrc": f'export PATH="$HOME/bin:$PATH"\nexport OPENAI_API_KEY={OPENAI}\nalias ll="ls -l"\n',
    ".claude.json": json.dumps(
        {"mcpServers": {"x": {"command": "x", "env": {"ANTHROPIC_API_KEY": ANTHROPIC}}}},
        indent=2,
    )
    + "\n",
    ".git-credentials": f"https://dev:{GIT}@github.com\n",
    ".gitconfig": "[user]\n\tname = Dev\n[credential]\n\thelper = store\n",
}


def _cli(*args: str, answers: str = "") -> Result:
    return runner.invoke(app, list(args), input=answers, env={"COLUMNS": "250"})


def _plain(result: Result) -> str:
    return Text.from_ansi(result.output).plain


def _state(home: Path) -> dict[str, tuple[str, int]]:
    state = {}
    for path in sorted(home.rglob("*")):
        rel = path.relative_to(home).as_posix()
        if rel.split("/")[0] == ".honeyjar":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "dir"
        state[rel] = (digest, path.stat().st_mode & 0o7777)
    return state


@pytest.fixture
def home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    for rel, text in FILES.items():
        (home / rel).write_text(text)
        (home / rel).chmod(0o600)
    return home


@pytest.fixture
def vault(home: Path) -> Vault:
    return Vault(home, keychain.default_store(keychain.VAULT_SERVICE))


def _honeyjar_files(home: Path) -> str:
    return "".join(
        p.read_bytes().decode("latin-1") for p in (home / ".honeyjar").rglob("*") if p.is_file()
    )


# --- transforms ---------------------------------------------------------------------


def test_npmrc_transform() -> None:
    text = (
        "//registry.npmjs.org/:_authToken=FAKE-a-0001\r\n"
        "//npm.example.com/:_authToken=${CORP_TOKEN}\n"
        "//npm.pkg.github.com/:_authToken = FAKE-b-0002\n"
        "//other.example.com/:_authToken=<token>\n"
    )
    out, moves = migrate_npmrc(text)
    assert out == (
        "//registry.npmjs.org/:_authToken=${NPM_TOKEN?}\r\n"
        "//npm.example.com/:_authToken=${CORP_TOKEN}\n"
        "//npm.pkg.github.com/:_authToken = ${NPM_TOKEN_NPM_PKG_GITHUB_COM?}\n"
        "//other.example.com/:_authToken=<token>\n"
    )
    assert moves == [
        Move("npm", "FAKE-a-0001", "NPM_TOKEN"),
        Move("npm-npm.pkg.github.com", "FAKE-b-0002", "NPM_TOKEN_NPM_PKG_GITHUB_COM"),
    ]
    assert migrate_npmrc(out) == (out, [])


def test_pypirc_transform() -> None:
    text = (
        "[distutils]\nindex-servers =\n    pypi\n    testpypi\n\n"
        "[pypi]\nusername = __token__\npassword = FAKE-p-0001\n\n"
        "[testpypi]\nusername = __token__\npassword: FAKE-p-0002\n"
    )
    out, moves = migrate_pypirc(text)
    assert "password" not in out
    assert "[testpypi]\nusername = __token__\n" in out
    assert [(m.name, m.env) for m in moves] == [
        ("pypi", "TWINE_PASSWORD"),
        ("pypi-testpypi", "TWINE_PASSWORD"),
    ]
    assert migrate_pypirc(out) == (out, [])


def test_shellrc_transform_keeps_other_lines() -> None:
    out, moves = migrate_shellrc(FILES[".zshrc"])
    assert moves == [Move("openai-api-key", OPENAI, "OPENAI_API_KEY")]
    lines = out.splitlines()
    assert lines[0] == 'export PATH="$HOME/bin:$PATH"'
    assert lines[1].startswith("# OPENAI_API_KEY moved to the honeyjar vault as openai-api-key")
    assert "honeyjar exec --secret openai-api-key=OPENAI_API_KEY -- <command>" in lines[1]
    assert lines[2] == 'alias ll="ls -l"'
    assert OPENAI not in out


@pytest.mark.parametrize("reference", [True, False])
def test_json_transform(reference: bool) -> None:
    out, moves = migrate_json(reference=reference)(FILES[".claude.json"])
    assert moves == [Move("anthropic-api-key", ANTHROPIC, "ANTHROPIC_API_KEY")]
    env = json.loads(out)["mcpServers"]["x"]["env"]
    assert env == ({"ANTHROPIC_API_KEY": "${ANTHROPIC_API_KEY}"} if reference else {})
    assert out.endswith("}\n")
    assert '\n  "mcpServers"' in out  # indent kept


def test_gitconfig_helper() -> None:
    assert use_helper_in_gitconfig("[credential]\n\thelper = store\n\thelper = cache\n", "x") == (
        "[credential]\n\thelper = x\n"
    )
    assert use_helper_in_gitconfig("[user]\n\tname = Dev", "x") == (
        "[user]\n\tname = Dev\n[credential]\n\thelper = x\n"
    )


def test_parse_git_credentials() -> None:
    [cred] = parse_git_credentials(f"https://dev:{GIT}@github.com:8443\nnot a url\n")
    assert (cred.protocol, cred.host, cred.username) == ("https", "github.com:8443", "dev")
    assert GIT not in repr(cred)
    assert GIT not in json.dumps(cred.public())


# --- storing ------------------------------------------------------------------------


class FailingStore(keychain.MemoryStore):
    def __init__(self, *, fail_on: str | None = None, corrupt: bool = False) -> None:
        super().__init__()
        self.fail_on = fail_on
        self.corrupt = corrupt

    def put(self, account: str, secret: bytes) -> None:
        if account == self.fail_on:
            raise keychain.KeychainError("keychain is locked")
        super().put(account, b"garbled" if self.corrupt else secret)


def test_store_moves_removes_what_it_created_on_failure(tmp_path: Path) -> None:
    store = FailingStore(fail_on="second")
    vault = Vault(tmp_path, store)
    moves = [Move("first", "FAKE-1", "A"), Move("second", "FAKE-2", "B")]
    with pytest.raises(MigrationSkipped, match="could not store in the vault: keychain is locked"):
        store_moves(vault, moves)
    assert store.items == {}
    assert vault.items() == []


def test_store_moves_verifies_the_read_back(tmp_path: Path) -> None:
    vault = Vault(tmp_path, FailingStore(corrupt=True))
    with pytest.raises(MigrationSkipped, match="did not read back"):
        store_moves(vault, [Move("first", "FAKE-1", "A")])
    assert vault.items() == []


def test_store_moves_reuses_identical_and_refuses_different(tmp_path: Path) -> None:
    vault = Vault(tmp_path, keychain.MemoryStore())
    vault.put("npm", "FAKE-1")
    assert store_moves(vault, [Move("npm", "FAKE-1", "NPM_TOKEN")]) == []
    with pytest.raises(MigrationSkipped, match="already has a different npm"):
        store_moves(vault, [Move("npm", "FAKE-2", "NPM_TOKEN")])
    assert vault.get("npm") == "FAKE-1"


# --- harden: file migrations --------------------------------------------------------


def test_plan_lists_migrations_with_exec_advice(home: Path) -> None:
    text = _plain(_cli("harden", "--home", str(home)))
    for key in ("migrate:npm", "migrate:pypi", "migrate:ai-config:~/.zshrc"):
        assert key in text
    assert "opt-in: add with --only migrate:ai-config:~/.claude.json" in text
    assert "honeyjar exec --secret npm=NPM_TOKEN -- <command>" in text
    assert "git credentials" in text  # no git helper found: advice only
    for secret in SECRETS:
        assert secret not in text


def test_migrate_then_undo_is_byte_identical(home: Path, vault: Vault) -> None:
    original = _state(home)
    only = "migrate:npm,migrate:pypi,migrate:ai-config:~/.zshrc,migrate:ai-config:~/.claude.json"
    result = _cli("harden", "--home", str(home), "--apply", "--only", only, answers="a\n")
    assert result.exit_code == 0, result.output
    assert "Applied 4 of 4 actions" in _plain(result)

    assert "_authToken=${NPM_TOKEN?}" in (home / ".npmrc").read_text()
    assert "password" not in (home / ".pypirc").read_text()
    assert "${ANTHROPIC_API_KEY}" in (home / ".claude.json").read_text()
    for rel in (".npmrc", ".pypirc", ".zshrc", ".claude.json"):
        content = (home / rel).read_text()
        assert not any(secret in content for secret in SECRETS), rel
        assert (home / rel).stat().st_mode & 0o777 == 0o600
    assert {i.name for i in vault.items()} == {
        "npm", "pypi", "openai-api-key", "anthropic-api-key",
    }  # fmt: skip
    assert vault.get("npm") == NPM
    assert vault.get("openai-api-key") == OPENAI
    for secret in SECRETS:
        assert secret not in result.output
        assert secret not in _honeyjar_files(home)  # backups are encrypted

    undone = _cli("undo", "--home", str(home))
    assert undone.exit_code == 0, undone.output
    assert "removed npm from the vault" in _plain(undone)
    assert _state(home) == original
    assert vault.items() == []
    assert keychain.default_store(keychain.VAULT_SERVICE).items == {}  # type: ignore[union-attr]


def test_store_failure_leaves_the_file_untouched(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failing = FailingStore(fail_on="npm")
    real = keychain.default_store
    monkeypatch.setattr(
        keychain,
        "default_store",
        lambda service=keychain.SERVICE: failing if service == keychain.VAULT_SERVICE else real(),
    )
    before = (home / ".npmrc").read_bytes()
    result = _cli("harden", "--home", str(home), "--apply", "--only", "migrate:npm", answers="y\n")
    assert "could not store in the vault" in _plain(result)
    assert (home / ".npmrc").read_bytes() == before
    assert failing.items == {}
    assert all(run.entries == [] for run in list_runs(home)[0])


def test_existing_different_vault_item_skips(home: Path, vault: Vault) -> None:
    vault.put("npm", "FAKE-someone-else-0009")
    before = (home / ".npmrc").read_bytes()
    result = _cli("harden", "--home", str(home), "--apply", "--only", "migrate:npm", answers="y\n")
    assert "already has a different npm" in _plain(result)
    assert (home / ".npmrc").read_bytes() == before
    assert vault.get("npm") == "FAKE-someone-else-0009"


def test_undo_keeps_vault_items_it_did_not_create(home: Path, vault: Vault) -> None:
    vault.put("npm", NPM)  # stored by hand before harden ran
    _cli("harden", "--home", str(home), "--apply", "--only", "migrate:npm", answers="y\n")
    assert "${NPM_TOKEN?}" in (home / ".npmrc").read_text()
    _cli("undo", "--home", str(home))
    assert NPM in (home / ".npmrc").read_text()
    assert vault.get("npm") == NPM


def test_no_keychain_skips_migrations(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keychain, "default_store", lambda _service=keychain.SERVICE: None)
    before = _state(home)
    result = _cli("harden", "--home", str(home), "--apply", "--only", "migrate:npm", answers="y\n")
    assert "Skipping migrate:npm" in _plain(result)
    assert _state(home) == before


# --- harden: git credentials --------------------------------------------------------


class FakeGit:
    """git --exec-path and a keychain credential helper, recording every call."""

    def __init__(self, exec_dir: Path, *, fail_store: bool = False) -> None:
        self.exec_dir = exec_dir
        self.fail_store = fail_store
        self.stored: dict[tuple[str, str, str], str] = {}
        self.calls: list[tuple[list[str], str | None]] = []

    def __call__(self, argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        self.calls.append((argv, stdin))
        if argv[1] == "--exec-path":
            return subprocess.CompletedProcess(argv, 0, f"{self.exec_dir}\n", "")
        attrs = dict(line.split("=", 1) for line in (stdin or "").splitlines() if "=" in line)
        key = (attrs["protocol"], attrs["host"], attrs.get("username", ""))
        out, code = "", 0
        if argv[1] == "store":
            if self.fail_store:
                code = 1
            else:
                self.stored[key] = attrs["password"]
        elif argv[1] == "get" and key in self.stored:
            out = "".join(f"{k}={v}\n" for k, v in attrs.items()) + f"password={self.stored[key]}\n"
        elif argv[1] == "erase":
            self.stored.pop(key, None)
        return subprocess.CompletedProcess(argv, code, out, "")


@pytest.fixture
def fake_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeGit:
    exec_dir = tmp_path / "git-core"
    exec_dir.mkdir()
    helper = exec_dir / f"git-credential-{helper_name()}"
    helper.write_text("#!/bin/sh\nexit 1\n")
    helper.chmod(0o755)
    fake = FakeGit(exec_dir)
    monkeypatch.setattr(migrations, "run_helper", fake)
    monkeypatch.setattr(
        "honeyjar.harden.find_tools", lambda *c: ["/fake/bin/git"] if "git" in c else []
    )
    return fake


def test_git_credentials_migrate_and_undo(home: Path, fake_git: FakeGit) -> None:
    original = _state(home)
    plan = _plain(_cli("harden", "--home", str(home)))
    assert "migrate:git-credentials" in plan
    assert f"git-credential-{helper_name()}" in plan
    result = _cli(
        "harden", "--home", str(home), "--apply", "--only", "migrate:git-credentials",
        answers="y\n",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert not (home / ".git-credentials").exists()
    gitconfig = (home / ".gitconfig").read_text()
    assert f"helper = {helper_name()}" in gitconfig
    assert "helper = store" not in gitconfig
    assert "name = Dev" in gitconfig
    assert fake_git.stored == {("https", "github.com", "dev"): GIT}
    for argv, _ in fake_git.calls:
        assert GIT not in " ".join(argv)
    assert GIT not in result.output
    assert GIT not in _honeyjar_files(home)

    undone = _cli("undo", "--home", str(home))
    assert undone.exit_code == 0, undone.output
    assert "recreated ~/.git-credentials from its backup" in _plain(undone)
    assert _state(home) == original
    assert fake_git.stored == {}


def test_git_helper_store_failure_changes_nothing(home: Path, fake_git: FakeGit) -> None:
    fake_git.fail_store = True
    before = _state(home)
    result = _cli(
        "harden", "--home", str(home), "--apply", "--only", "migrate:git-credentials",
        answers="y\n",
    )  # fmt: skip
    assert "could not store github.com" in _plain(result)
    assert _state(home) == before
    assert fake_git.stored == {}


def test_git_credentials_without_gitconfig(home: Path, fake_git: FakeGit) -> None:
    (home / ".gitconfig").unlink()
    original = _state(home)
    _cli(
        "harden", "--home", str(home), "--apply", "--only", "migrate:git-credentials",
        answers="y\n",
    )  # fmt: skip
    assert (home / ".gitconfig").read_text() == f"[credential]\n\thelper = {helper_name()}\n"
    assert (home / ".gitconfig").stat().st_mode & 0o777 == 0o600
    _cli("undo", "--home", str(home))
    assert _state(home) == original
    assert fake_git.stored == {}


def test_find_helper_next_to_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """git-scm.com's macOS installer puts the helper beside git, not in --exec-path."""
    bin_dir, core = tmp_path / "bin", tmp_path / "git-core"
    bin_dir.mkdir()
    core.mkdir()
    monkeypatch.setattr(migrations, "run_helper", FakeGit(core))
    assert migrations.find_helper(str(bin_dir / "git"), "darwin") is None
    helper = bin_dir / "git-credential-osxkeychain"
    helper.write_text("#!/bin/sh\n")
    assert migrations.find_helper(str(bin_dir / "git"), "darwin") is None  # not executable
    helper.chmod(0o755)
    assert migrations.find_helper(str(bin_dir / "git"), "darwin") == str(helper)
    assert migrations.find_helper(str(bin_dir / "git"), "linux") is None
