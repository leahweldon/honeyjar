from __future__ import annotations

import pytest

from honeyjar.settings import (
    BUN_SECONDS,
    PNPM_MINUTES,
    TOOLS,
    edit_bunfig,
    edit_npmrc,
    edit_pip_conf,
    edit_pnpm_config,
    edit_uv_toml,
    edit_yarnrc,
    ini_set,
    ini_value,
)


def _kept(original: str, edited: str) -> None:
    """Every original line survives, in order."""
    remaining = iter(edited.splitlines())
    for line in original.splitlines():
        assert any(line == candidate for candidate in remaining), line


# --- INI ----------------------------------------------------------------------


def test_ini_value_and_set_sections() -> None:
    text = "# top\n[global]\ntimeout = 60\n; c\n\n[install]\nfoo: bar\n"
    assert ini_value(text, "timeout", "global") == "60"
    assert ini_value(text, "foo", "install") == "bar"
    assert ini_value(text, "foo", "global") is None
    assert ini_value(text, "x", "missing") is None
    edited = ini_set(text, "timeout", "30", section="global")
    assert "timeout = 30\n" in edited
    edited = ini_set(text, "retries", "5", section="global")
    assert edited.index("retries = 5") < edited.index("[install]")
    _kept(text, edited)
    assert ini_set(text, "k", "v", section="new").endswith("[new]\nk = v\n")


@pytest.mark.parametrize(
    ("text", "expected_tail"),
    [("", "[global]\nk = v\n"), ("a=1", "a=1\n\n[global]\nk = v\n"),
     ("a=1\n", "a=1\n\n[global]\nk = v\n"), ("a=1\n\n", "a=1\n\n[global]\nk = v\n")],
)  # fmt: skip
def test_ini_new_section_spacing(text: str, expected_tail: str) -> None:
    assert ini_set(text, "k", "v", section="global") == expected_tail


def test_ini_ignores_commented_keys_and_keeps_crlf() -> None:
    text = "; ignore-scripts=true\r\nregistry=x\r\n"
    assert ini_value(text, "ignore-scripts") is None
    edited = ini_set("a=1\r\nb=2\r\n", "a", "9", sep="=")
    assert edited == "a=9\r\nb=2\r\n"
    assert ini_set("a=1", "b", "2", sep="=") == "a=1\nb=2\n"


# --- npm ----------------------------------------------------------------------


def test_npmrc_adds_both_settings_and_keeps_everything() -> None:
    text = "registry=https://registry.npmjs.org/\n//r/:_authToken=FAKE-x\n"
    edited, changes = edit_npmrc(text)
    assert changes == ["ignore-scripts=true", "min-release-age=7"]
    assert edited == text + "ignore-scripts=true\nmin-release-age=7\n"
    assert edit_npmrc(edited) == (edited, [])


@pytest.mark.parametrize(
    ("text", "changes"),
    [
        ("ignore-scripts=false\nmin-release-age=1\n", ["ignore-scripts=true", "min-release-age=7"]),
        ("ignore-scripts = true\nmin-release-age = 14\n", []),
        ("ignore-scripts=TRUE\nmin-release-age=abc\n", ["min-release-age=7"]),
    ],
)
def test_npmrc_existing_values(text: str, changes: list[str]) -> None:
    edited, made = edit_npmrc(text)
    assert made == changes
    assert edit_npmrc(edited)[1] == []
    assert edited.count("ignore-scripts") == 1
    assert edited.count("min-release-age") == 1


# --- pip ----------------------------------------------------------------------


def test_pip_conf_with_continuation_lines() -> None:
    text = (
        "[global]\nextra-index-url =\n    https://a.example.com/simple\n"
        "    https://b.example.com/simple\n\n[install]\nuser = true\n"
    )
    edited, changes = edit_pip_conf(text)
    assert changes == ["[global] uploaded-prior-to = P7D"]
    assert "    https://b.example.com/simple\nuploaded-prior-to = P7D\n\n[install]" in edited
    _kept(text, edited)
    assert edit_pip_conf(edited) == (edited, [])


@pytest.mark.parametrize(
    ("text", "changed"),
    [
        ("[global]\nuploaded-prior-to = P14D\n", False),
        ("[install]\nuploaded-prior-to = P7D\n", False),
        ("[global]\nuploaded-prior-to = 2026-01-01T00:00:00Z\n", False),
        ("[global]\nuploaded-prior-to = P1D\n", True),
        ("[global]\nuploaded-prior-to =\n", True),
        ("", True),
    ],
)
def test_pip_conf_existing_values(text: str, changed: bool) -> None:
    edited, changes = edit_pip_conf(text)
    assert bool(changes) is changed
    assert edit_pip_conf(edited)[1] == []


# --- YAML ---------------------------------------------------------------------


def test_yarnrc_keeps_comments_and_quotes() -> None:
    text = (
        "# project defaults\n"
        'npmRegistryServer: "https://registry.npmjs.org"  # registry\n'
        "enableScripts: true\n"
        "npmScopes:\n"
        "  acme:\n"
        '    npmAuthToken: "${ACME_TOKEN}"\n'
    )
    edited, changes = edit_yarnrc(text)
    assert changes == ["enableScripts: false", 'npmMinimalAgeGate: "1w"']
    assert "# project defaults" in edited
    assert '"https://registry.npmjs.org"  # registry' in edited
    assert 'npmAuthToken: "${ACME_TOKEN}"' in edited
    assert "enableScripts: false" in edited
    assert "npmMinimalAgeGate: 1w" in edited
    assert edit_yarnrc(edited) == (edited, [])


def test_yarnrc_leaves_existing_gate_and_default_scripts() -> None:
    text = 'npmMinimalAgeGate: "3d"\n'
    assert edit_yarnrc(text) == (text, [])


def test_pnpm_config() -> None:
    text = "# pnpm global settings\nstoreDir: ~/.pnpm-store\ndangerouslyAllowAllBuilds: true\n"
    edited, changes = edit_pnpm_config(text)
    assert changes == [f"minimumReleaseAge: {PNPM_MINUTES}", "dangerouslyAllowAllBuilds: false"]
    assert "# pnpm global settings" in edited
    assert edit_pnpm_config(edited) == (edited, [])
    assert edit_pnpm_config("minimumReleaseAge: 20160\n")[1] == []
    assert edit_pnpm_config("minimumReleaseAge: 60\n")[1] == [f"minimumReleaseAge: {PNPM_MINUTES}"]
    assert edit_pnpm_config("")[0] == f"minimumReleaseAge: {PNPM_MINUTES}\n"


def test_yaml_keeps_comment_only_files() -> None:
    edited, _ = edit_pnpm_config("# just a comment\n# and another\n")
    assert edited == f"# just a comment\n# and another\nminimumReleaseAge: {PNPM_MINUTES}\n"
    assert edit_yarnrc("# note")[0] == "# note\nnpmMinimalAgeGate: 1w\n"
    assert edit_pnpm_config(edited)[1] == []


def test_yaml_must_be_a_mapping() -> None:
    with pytest.raises(ValueError, match="mapping"):
        edit_pnpm_config("- a\n- b\n")


# --- TOML ---------------------------------------------------------------------


def test_bunfig() -> None:
    text = '# bun settings\n[install]\n# keep exact\nexact = true\n\n[run]\nshell = "bun"\n'
    edited, changes = edit_bunfig(text)
    assert changes == [f"[install] minimumReleaseAge = {BUN_SECONDS}"]
    _kept(text, edited)
    assert f"minimumReleaseAge = {BUN_SECONDS}" in edited
    assert edit_bunfig(edited) == (edited, [])
    assert "[install]" in edit_bunfig("")[0]
    assert edit_bunfig("[install]\nminimumReleaseAge = 1209600\n")[1] == []
    with pytest.raises(ValueError, match="not a table"):
        edit_bunfig('install = "x"\n')


def test_uv_toml() -> None:
    text = '# uv\n[[index]]\nname = "corp"\nurl = "https://example.com/simple"\n'
    edited, changes = edit_uv_toml(text)
    assert changes == ['exclude-newer = "1 week"']
    _kept(text, edited)
    assert edited.index("exclude-newer") < edited.index("[[index]]")
    assert edit_uv_toml(edited) == (edited, [])
    assert edit_uv_toml('exclude-newer = "2026-01-01T00:00:00Z"\n')[1] == []


def test_tool_table() -> None:
    assert [t.tool for t in TOOLS] == ["npm", "pnpm", "yarn", "bun", "pip", "uv"]
    for tool in TOOLS:
        assert tool.paths
        assert tool.reason
        assert tool.trade_off
        assert tool.opt_in
        assert tool.note == f"{tool.tool}. Trade-off: {tool.trade_off}. Opt back in: {tool.opt_in}."
