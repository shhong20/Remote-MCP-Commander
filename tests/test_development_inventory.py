import json
import os

import pytest

from remote_mcp_commander.agent import development_inventory as inventory
from remote_mcp_commander.config import Settings
from remote_mcp_commander.protocol import CommandDiscoveryResult

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor inventory")


def settings(roots, allowed, **kw):
    args = {
        "operation_mode": "personal",
        "development_environment_roots_json": json.dumps([str(p) for p in roots]),
        "allowed_roots_json": json.dumps([str(p) for p in allowed]),
    }
    return Settings(**(args | kw))


def test_conda_inventory_reads_only_metadata_names(tmp_path):
    root = tmp_path.resolve() / "miniconda"
    meta = root / "conda-meta"
    meta.mkdir(parents=True)
    (meta / "python-3.12.10-build.json").touch()
    env = root / "envs" / "research"
    (env / "conda-meta").mkdir(parents=True)
    (env / "conda-meta" / "python-3.11.9-build.json").touch()
    (env / "conda-meta" / "pytest-8.3.2-build.json").touch()
    (env / "conda-meta" / "python-9.9.9-fake.json").symlink_to(meta)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "complete"
    base, research = result.environments
    assert base.python_metadata_versions == ["3.12.10"]
    assert research.name == "research"
    assert research.python_metadata_versions == ["3.11.9"]
    assert research.pytest_metadata_versions == ["8.3.2"]
    assert str(root) not in result.model_dump_json()


def test_explicit_venv_marker(tmp_path):
    root = tmp_path.resolve()
    (root / "pyvenv.cfg").touch()
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "complete"
    assert result.environments[0].kind == "venv"


def test_inventory_requires_explicit_allowed_root(tmp_path):
    root = tmp_path.resolve()
    assert inventory.discover_development_inventory(settings([root], [])).state == (
        "invalid_configuration"
    )
    assert inventory.discover_development_inventory(
        settings([root], [root], operation_mode="hardened")
    ).state == "disabled"


def test_no_symlink_traversal(tmp_path):
    root = tmp_path.resolve()
    outside = root / "outside"
    outside.mkdir()
    (outside / "pyvenv.cfg").touch()
    allowed = root / "allowed"
    allowed.mkdir()
    link = allowed / "link"
    link.symlink_to(outside, target_is_directory=True)
    result = inventory.discover_development_inventory(settings([link], [allowed]))
    assert result.state == "partial"
    assert result.unreadable_count == 1
    assert result.environments == []


def test_scan_budget(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    (root / "conda-meta").mkdir()
    for name in ("a", "b", "c"):
        (root / "envs" / name / "conda-meta").mkdir(parents=True)
    monkeypatch.setattr(inventory, "MAX_ENVS", 2)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "partial"
    assert result.truncated
    assert len(result.environments) == 2


def test_old_agent_payload_has_no_inventory():
    result = CommandDiscoveryResult(request_id="old", operation_mode="personal")
    assert result.development_inventory is None
