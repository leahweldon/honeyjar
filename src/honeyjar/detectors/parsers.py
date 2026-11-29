"""Format parsers shared by detectors. They return values; they never print."""

from __future__ import annotations

import configparser
import json
import re
import tomllib
from collections.abc import Iterator
from typing import Any

import yaml

MAX_NODES = 200_000


def load_json(text: str) -> Any:
    return json.loads(text)


def load_yaml(text: str) -> Any:
    return yaml.safe_load(text)


def load_toml(text: str) -> dict[str, Any]:
    return tomllib.loads(text)


def load_ini(text: str) -> configparser.RawConfigParser:
    parser = configparser.RawConfigParser(strict=False, interpolation=None)
    parser.read_string(text)
    return parser


def walk_strings(data: Any) -> Iterator[tuple[str | None, str]]:
    """Yield ``(key, value)`` for every string leaf of a parsed JSON/YAML/TOML tree.

    ``key`` is the nearest mapping key (None for top-level or list items).
    Shared YAML anchors are visited once, and very large trees raise.
    """
    stack: list[tuple[str | None, Any]] = [(None, data)]
    seen: set[int] = set()
    visited = 0
    while stack:
        key, node = stack.pop()
        visited += 1
        if visited > MAX_NODES:
            raise ValueError("document too large")
        if isinstance(node, dict | list):
            if id(node) in seen:
                continue
            seen.add(id(node))
            items: list[tuple[str | None, Any]]
            if isinstance(node, dict):
                items = [(str(k), v) for k, v in node.items()]
            else:
                items = [(None, v) for v in node]
            stack.extend(reversed(items))
        elif isinstance(node, str):
            yield key, node


def mapping(value: Any) -> dict[str, Any]:
    """``value`` if it is a dict, else an empty dict."""
    return value if isinstance(value, dict) else {}


def string(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


_DOTENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s?(.*)$")


def parse_dotenv(text: str) -> Iterator[tuple[int, str, str]]:
    """Yield ``(line, key, value)`` for each assignment in a dotenv file."""
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        match = _DOTENV_LINE.match(line)
        if match:
            yield number, match.group(1), _dotenv_value(match.group(2).strip())


def _dotenv_value(raw: str) -> str:
    if raw[:1] in {'"', "'"}:
        quote = raw[0]
        end = raw.find(quote, 1)
        while quote == '"' and end > 0 and raw[end - 1] == "\\":
            end = raw.find(quote, end + 1)
        body = raw[1:end] if end > 0 else raw[1:]
        if quote == '"':
            body = body.replace('\\"', '"').replace("\\n", "\n")
        return body
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def parse_netrc(text: str) -> Iterator[tuple[str, str, int]]:
    """Yield ``(machine, password, line)`` from a netrc file."""
    words: list[tuple[str, int]] = []
    in_macro = False
    for number, line in enumerate(text.splitlines(), start=1):
        if in_macro:
            in_macro = bool(line.strip())
            continue
        if line.lstrip().startswith("#"):
            continue
        for word in line.split():
            words.append((word, number))
            if word == "macdef":
                in_macro = True
    machine = "default"
    i = 0
    while i < len(words):
        keyword, _ = words[i]
        if keyword == "default":
            machine = "default"
            i += 1
            continue
        if keyword in {"machine", "login", "password", "account", "macdef"} and i + 1 < len(words):
            value, number = words[i + 1]
            if keyword == "machine":
                machine = value
            elif keyword == "password":
                yield machine, value, number
            i += 2
            continue
        i += 1
