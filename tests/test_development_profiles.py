import json
import os

import pytest

from remote_mcp_commander.agent.development_profiles import load_development_profiles
from remote_mcp_commander.config import Settings

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX profile declarations")


def config(root, profiles, **kwargs):
    values = {
        "_env_file": None,
        "operation_mode": "personal",
        "allowed_roots_json": json.dumps([str(root)]),
        "development_execution_profiles_json": json.dumps(profiles),
    }
    return Settings(**(values | kwargs))


def test_default_inventory_does_not_register_execution(tmp_path):
    s = config(tmp_path, {}, development_environment_roots_json=json.dumps([str(tmp_path)]))
    assert load_development_profiles(s) == {}


def test_explicit_profile_declaration(tmp_path):
    prefix = tmp_path / "envs" / "research"
    s = config(tmp_path, {"research": {"prefix": str(prefix), "tools": ["python", "pytest"]}})
    p = load_development_profiles(s)["research"]
    assert p.prefix == prefix
    assert p.tools == frozenset({"python", "pytest"})
    assert not prefix.exists()  # Declaration validation performs no filesystem lookup.


def test_hardened_profile_disabled(tmp_path):
    s = config(tmp_path, {"research": {"prefix": str(tmp_path), "tools": ["python"]}},
               operation_mode="hardened")
    assert load_development_profiles(s) == {}


@pytest.mark.parametrize("name", ["../research", "/tmp/env", "bad name", "a" * 49])
def test_invalid_profile_id(tmp_path, name):
    with pytest.raises(ValueError):
        load_development_profiles(config(tmp_path, {
            name: {"prefix": str(tmp_path), "tools": ["python"]},
        }))


@pytest.mark.parametrize("tools", [[], ["bash"], ["python", "python"], "python", [1]])
def test_invalid_tools(tmp_path, tools):
    with pytest.raises(ValueError):
        load_development_profiles(config(tmp_path, {
            "research": {"prefix": str(tmp_path), "tools": tools},
        }))


def test_explicit_root_required(tmp_path):
    profiles = {"research": {"prefix": str(tmp_path), "tools": ["python"]}}
    with pytest.raises(ValueError):
        load_development_profiles(config(tmp_path, profiles, allowed_roots_json="[]"))


def test_outside_root_and_traversal_rejected(tmp_path):
    for prefix in (str(tmp_path.parent), str(tmp_path / ".." / "other"), "relative"):
        with pytest.raises(ValueError):
            load_development_profiles(config(tmp_path, {
                "research": {"prefix": prefix, "tools": ["pytest"]},
            }))


def test_duplicate_json_keys_rejected(tmp_path):
    raw = '{"research": {}, "research": {}}'
    with pytest.raises(ValueError):
        load_development_profiles(config(tmp_path, {}, development_execution_profiles_json=raw))


def test_unknown_fields_rejected(tmp_path):
    with pytest.raises(ValueError):
        load_development_profiles(config(tmp_path, {
            "research": {"prefix": str(tmp_path), "tools": ["python"], "argv": ["echo"]},
        }))


def test_allowlist_not_widened(tmp_path, monkeypatch):
    monkeypatch.setattr(Settings, "executable_allowlist", property(lambda _: {"pytest"}))
    with pytest.raises(ValueError):
        load_development_profiles(config(tmp_path, {
            "research": {"prefix": str(tmp_path), "tools": ["pytest"]},
        }))
