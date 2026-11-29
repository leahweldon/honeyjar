from __future__ import annotations

from typing import Any

import pytest

from honeyjar.detectors import parsers
from honeyjar.detectors.parsers import (
    load_yaml,
    mapping,
    parse_dotenv,
    parse_netrc,
    string,
    walk_strings,
)


def test_walk_strings_yields_nearest_key_in_order() -> None:
    data = {"a": "1", "env": {"X_TOKEN": "2", "n": 3}, "args": ["--flag", {"k": "4"}]}
    assert list(walk_strings(data)) == [
        ("a", "1"),
        ("X_TOKEN", "2"),
        (None, "--flag"),
        ("k", "4"),
    ]


def test_walk_strings_visits_yaml_anchors_once() -> None:
    data = load_yaml("base: &b {token: x}\none: *b\ntwo: *b\n")
    assert list(walk_strings(data)) == [("token", "x")]


def test_walk_strings_limits_size(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parsers, "MAX_NODES", 3)
    with pytest.raises(ValueError, match="too large"):
        list(walk_strings(["a", "b", "c", "d"]))


@pytest.mark.parametrize(("value", "expected"), [({"a": 1}, {"a": 1}), ([1], {}), (None, {})])
def test_mapping(value: Any, expected: dict[str, Any]) -> None:
    assert mapping(value) == expected


@pytest.mark.parametrize(("value", "expected"), [("x", "x"), ("  ", None), (3, None)])
def test_string(value: Any, expected: str | None) -> None:
    assert string(value) == expected


def test_parse_dotenv() -> None:
    text = (
        "# comment\n"
        "PLAIN=value # trailing comment\n"
        "export EXPORTED=yes\n"
        "SPACED = spaced\n"
        'DOUBLE="a \\"quoted\\" value\\nnext"\n'
        "SINGLE='keep # this'\n"
        'UNTERMINATED="open\n'
        "EMPTY=\n"
        "not an assignment\n"
        "  # indented comment=1\n"
        "HASH=abc#def\n"
    )
    assert list(parse_dotenv(text)) == [
        (2, "PLAIN", "value"),
        (3, "EXPORTED", "yes"),
        (4, "SPACED", "spaced"),
        (5, "DOUBLE", 'a "quoted" value\nnext'),
        (6, "SINGLE", "keep # this"),
        (7, "UNTERMINATED", "open"),
        (8, "EMPTY", ""),
        (11, "HASH", "abc#def"),
    ]


def test_parse_netrc() -> None:
    text = (
        "# comment line password nope\n"
        "machine a.example.com login alice password FAKE-netrc-0001\n"
        "machine b.example.com\n"
        "  login bob\n"
        "  account acct\n"
        "  password FAKE-netrc-0002\n"
        "macdef init\n"
        "password inside-macro\n"
        "\n"
        "default login anon password FAKE-netrc-0003\n"
        "machine\n"
    )
    assert list(parse_netrc(text)) == [
        ("a.example.com", "FAKE-netrc-0001", 2),
        ("b.example.com", "FAKE-netrc-0002", 6),
        ("default", "FAKE-netrc-0003", 10),
    ]
