"""Cross-file checks for the machine-readable manifest (mcp.json).

mcp.json is the first thing tooling and new users read, so a value that drifts
away from the code sends every client to the wrong endpoint without any error
message. The Lua plugin talks to an AI server on port 8888; that is a different
number from the port this MCP server listens on, and mixing the two up is
exactly the mistake these tests are here to catch.
"""

from __future__ import annotations

import ast
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "mcp.json"
SERVER_SOURCE = ROOT / "mcp_server" / "mcp_cheatengine.py"
RELAY_SOURCE = ROOT / "mcp_server" / "ce_tcp_relay.py"


@pytest.fixture(scope="module")
def manifest():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def _module_constant(path: pathlib.Path, name: str):
    """Read a module-level constant without importing the module."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    return ast.literal_eval(node.value)
    raise AssertionError(f"{name} is not defined in {path.name}")


def test_manifest_port_matches_server_default(manifest):
    assert manifest["mcp"]["server"]["port"] == _module_constant(
        SERVER_SOURCE, "DEFAULT_TCP_PORT"
    )


def test_manifest_host_matches_server_default(manifest):
    assert manifest["mcp"]["server"]["host"] == _module_constant(
        SERVER_SOURCE, "DEFAULT_TCP_HOST"
    )


def test_relay_uses_the_same_default_port_as_the_server():
    assert _module_constant(RELAY_SOURCE, "DEFAULT_PORT") == _module_constant(
        SERVER_SOURCE, "DEFAULT_TCP_PORT"
    )


def test_command_count_matches_categories(manifest):
    declared = manifest["commands"]["count"]
    actual = sum(
        len(category["commands"]) for category in manifest["commands"]["categories"]
    )
    assert declared == actual


def test_every_command_is_documented(manifest):
    for category in manifest["commands"]["categories"]:
        for command in category["commands"]:
            for field in ("name", "description", "syntax", "example"):
                value = str(command.get(field, "")).strip()
                assert value, f"{command} is missing {field}"


def test_command_names_are_unique(manifest):
    names = [
        command["name"]
        for category in manifest["commands"]["categories"]
        for command in category["commands"]
    ]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    assert not duplicates, f"duplicated command names: {duplicates}"
