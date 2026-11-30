"""honeyjar vault and honeyjar exec."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner, Result

from honeyjar import keychain
from honeyjar.cli import app
from honeyjar.vault import Vault, VaultError, check_env, env_name, slug

runner = CliRunner()
SECRET = "FAKE-vault-secret-0001"
CHILD = (
    "import hashlib, os, sys\n"
    "value = os.environ.get(sys.argv[1])\n"
    "print(sys.argv[1], 'set' if value else 'unset',"
    " 'match' if value and hashlib.sha256(value.encode()).hexdigest() == sys.argv[2] else '')\n"
)


def _cli(*args: str, stdin: str = "") -> Result:
    return runner.invoke(app, list(args), input=stdin, env={"COLUMNS": "200"})


def _plain(result: Result) -> str:
    return Text.from_ansi(result.output).plain


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@pytest.fixture
def vault_store() -> keychain.MemoryStore:
    store = keychain.default_store(keychain.VAULT_SERVICE)
    assert isinstance(store, keychain.MemoryStore)
    return store


# --- vault ------------------------------------------------------------------------


def test_store_list_and_remove(tmp_path: Path, vault_store: keychain.MemoryStore) -> None:
    stored = _cli("vault", "store", "npm", "--home", str(tmp_path), stdin=SECRET + "\n")
    assert stored.exit_code == 0, stored.output
    assert vault_store.items["npm"] == SECRET.encode()
    listed = _plain(_cli("vault", "list", "--home", str(tmp_path)))
    assert "npm" in listed
    assert "NPM" in listed
    assert SECRET not in stored.output + listed
    index = (tmp_path / ".honeyjar/vault.json").read_text()
    assert SECRET not in index
    assert set(json.loads(index)["items"]) == {"npm"}
    assert (tmp_path / ".honeyjar/vault.json").stat().st_mode & 0o777 == 0o600
    removed = _cli("vault", "rm", "npm", "--home", str(tmp_path))
    assert removed.exit_code == 0
    assert "npm" not in vault_store.items
    assert "The vault is empty" in _plain(_cli("vault", "list", "--home", str(tmp_path)))


def test_hidden_prompt_when_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    prompts: list[tuple[str, bool]] = []

    def prompt(text: str, *, hide_input: bool, confirmation_prompt: bool) -> str:
        prompts.append((text, hide_input and confirmation_prompt))
        return SECRET

    monkeypatch.setattr("honeyjar.cli.typer.prompt", prompt)
    from honeyjar.cli import _read_secret

    assert _read_secret() == SECRET
    assert prompts == [("Secret", True)]


def test_store_refuses_overwrite_unless_replace(tmp_path: Path) -> None:
    _cli("vault", "store", "npm", "--home", str(tmp_path), stdin=SECRET)
    again = _cli("vault", "store", "npm", "--home", str(tmp_path), stdin="FAKE-other-0002")
    assert again.exit_code == 2
    assert "already exists; use --replace" in again.output
    replaced = _cli("vault", "store", "npm", "--replace", "--home", str(tmp_path), stdin="x2")
    assert replaced.exit_code == 0
    assert Vault(tmp_path, keychain.default_store(keychain.VAULT_SERVICE)).get("npm") == "x2"


@pytest.mark.parametrize(("name", "value"), [("Bad Name", SECRET), ("ok", "")])
def test_store_validation(tmp_path: Path, name: str, value: str) -> None:
    result = _cli("vault", "store", name, "--home", str(tmp_path), stdin=value)
    assert result.exit_code == 2


def test_vault_without_keychain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keychain, "default_store", lambda _service=keychain.SERVICE: None)
    result = _cli("vault", "store", "npm", "--home", str(tmp_path), stdin=SECRET)
    assert result.exit_code == 2
    assert "No OS keychain" in result.output
    assert _cli("vault", "rm", "npm", "--home", str(tmp_path)).exit_code == 2


def test_unreadable_index(tmp_path: Path) -> None:
    (tmp_path / ".honeyjar").mkdir()
    (tmp_path / ".honeyjar/vault.json").write_text("{")
    assert _cli("vault", "list", "--home", str(tmp_path)).exit_code == 2


def test_vault_api(tmp_path: Path) -> None:
    vault = Vault(tmp_path, keychain.MemoryStore())
    vault.put("pypi", SECRET, now=datetime(2026, 11, 30, 9, 0, tzinfo=UTC))
    [item] = vault.items()
    assert (item.name, item.created) == ("pypi", datetime(2026, 11, 30, 9, 0, tzinfo=UTC))
    assert vault.matches("pypi", SECRET)
    assert not vault.matches("pypi", "wrong")
    assert not vault.matches("missing", SECRET)
    vault.put("pypi", "new", replace=True, now=datetime(2027, 1, 1, tzinfo=UTC))
    assert vault.items()[0].created == item.created  # replacing keeps the creation date
    assert vault.store is not None
    vault.store.put("binary", b"\xff\xfe")
    with pytest.raises(VaultError, match="not text"):
        vault.get("binary")


@pytest.mark.parametrize(
    ("text", "expected"),
    [("OPENAI_API_KEY", "openai-api-key"), ("npm", "npm"), ("--", "secret"), ("A b/C", "a-b-c")],
)
def test_slug(text: str, expected: str) -> None:
    assert slug(text) == expected


def test_env_names() -> None:
    assert env_name("openai-api-key") == "OPENAI_API_KEY"
    assert check_env("NPM_TOKEN") == "NPM_TOKEN"
    with pytest.raises(VaultError):
        check_env("1BAD")


def test_secret_never_in_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    calls: list[tuple[list[str], str | None]] = []
    stored: dict[str, str] = {}

    def fake_security(argv: list[str], stdin: str | None) -> subprocess.CompletedProcess[str]:
        calls.append((argv, stdin))
        if argv[1] == "-i":
            tokens = (stdin or "").split()
            stored[tokens[tokens.index("-a") + 1]] = tokens[tokens.index("-w") + 1]
            return subprocess.CompletedProcess(argv, 0, "", "")
        account = argv[argv.index("-a") + 1]
        return subprocess.CompletedProcess(argv, 0, stored.get(account, "") + "\n", "")

    store = keychain.MacKeychain(tmp_path / "t.keychain-db", service=keychain.VAULT_SERVICE)
    monkeypatch.setattr(keychain, "_run", fake_security)
    monkeypatch.setattr(keychain, "default_store", lambda _service=keychain.SERVICE: store)
    _cli("vault", "store", "openai-api-key", "--home", str(tmp_path), stdin=SECRET)
    result = _cli(
        "exec", "--home", str(tmp_path), "--secret", "openai-api-key", "--",
        sys.executable, "-c", CHILD, "OPENAI_API_KEY", _digest(SECRET),
    )  # fmt: skip
    child_output = capfd.readouterr().out
    assert "OPENAI_API_KEY set match" in child_output
    assert SECRET not in child_output
    hex_value = SECRET.encode().hex()
    for argv, _ in calls:
        assert SECRET not in " ".join(argv)
        assert hex_value not in " ".join(argv)
    assert any(hex_value in (stdin or "") and '-T ""' in (stdin or "") for _, stdin in calls)
    assert SECRET not in result.output


# --- exec -------------------------------------------------------------------------


def _run_exec(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run honeyjar exec in-process via CliRunner but capture the child's real output."""
    result = runner.invoke(app, ["exec", "--home", str(home), *args])
    return subprocess.CompletedProcess(args, result.exit_code, result.output, "")


def test_exec_passes_secret_only_to_the_child(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    Vault(tmp_path, keychain.default_store(keychain.VAULT_SERVICE)).put("npm", SECRET)
    assert "NPM_TOKEN" not in os.environ
    result = _run_exec(
        tmp_path, "--secret", "npm=NPM_TOKEN", "--",
        sys.executable, "-c", CHILD, "NPM_TOKEN", _digest(SECRET),
    )  # fmt: skip
    child_output = capfd.readouterr().out + result.stdout
    assert result.returncode == 0
    assert "NPM_TOKEN set match" in child_output
    assert SECRET not in child_output
    assert "NPM_TOKEN" not in os.environ  # honeyjar's own environment is untouched


def test_exec_default_variable_name_and_several_secrets(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    vault = Vault(tmp_path, keychain.default_store(keychain.VAULT_SERVICE))
    vault.put("openai-api-key", SECRET)
    vault.put("pypi", "FAKE-pypi-0002")
    _run_exec(
        tmp_path, "--secret", "openai-api-key", "--secret", "pypi=TWINE_PASSWORD", "--",
        sys.executable, "-c",
        "import os; names = ('OPENAI_API_KEY', 'TWINE_PASSWORD');"
        " print(sorted(k for k in names if os.environ.get(k)))",
    )  # fmt: skip
    assert "['OPENAI_API_KEY', 'TWINE_PASSWORD']" in capfd.readouterr().out


def test_children_of_the_command_inherit_the_secret(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Documented caveat: anything the command starts sees the variable too."""
    Vault(tmp_path, keychain.default_store(keychain.VAULT_SERVICE)).put("npm", SECRET)
    grandchild = (
        "import subprocess, sys; subprocess.run("
        f"[sys.executable, '-c', {CHILD!r}, 'NPM_TOKEN', '{_digest(SECRET)}'])"
    )
    _run_exec(tmp_path, "--secret", "npm=NPM_TOKEN", "--", sys.executable, "-c", grandchild)
    assert "NPM_TOKEN set match" in capfd.readouterr().out


def test_exec_exit_codes(tmp_path: Path) -> None:
    Vault(tmp_path, keychain.default_store(keychain.VAULT_SERVICE)).put("npm", SECRET)
    code = _run_exec(tmp_path, "--secret", "npm", "--", sys.executable, "-c", "raise SystemExit(7)")
    assert code.returncode == 7
    missing = _run_exec(tmp_path, "--secret", "npm", "--", "definitely-not-a-command-xyz")
    assert missing.returncode == 127
    assert "command not found" in missing.stdout


def test_exec_refuses_before_running(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    touch = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    unknown = _run_exec(tmp_path, "--secret", "missing", "--", *touch)
    assert unknown.returncode == 2
    assert "no item missing" in unknown.stdout
    bad_var = _run_exec(tmp_path, "--secret", "npm=1BAD", "--", *touch)
    assert bad_var.returncode == 2
    assert _run_exec(tmp_path, "--secret", "npm").returncode == 2
    assert not marker.exists()
