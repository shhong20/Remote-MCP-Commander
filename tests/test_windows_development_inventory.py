import json
import os

import pytest

from remote_mcp_commander.agent import windows_development_inventory as inventory
from remote_mcp_commander.agent.development_inventory import discover_development_inventory
from remote_mcp_commander.config import Settings


def settings(roots, allowed, **kw):
    return Settings(_env_file=None, **({
        "operation_mode": "personal",
        "windows_verified_read_enabled": True,
        "development_environment_roots_json": json.dumps([str(p) for p in roots]),
        "allowed_roots_json": json.dumps([str(p) for p in allowed]),
    } | kw))


@pytest.mark.parametrize("root,allowed", [
    (r"C:\project-other", r"C:\project"),
    (r"C:\project", "C:/"),
    (r"\\server\share", r"C:\project"),
])
def test_windows_inventory_requires_explicit_nonvolume_boundary(root, allowed):
    assert inventory.discover_windows_inventory(settings([root], [allowed])).state == (
        "invalid_configuration"
    )


def test_windows_inventory_disabled_without_verified_read():
    assert inventory.discover_windows_inventory(
        settings([r"C:\project"], [r"C:\project"], windows_verified_read_enabled=False)
    ).state == "disabled"


@pytest.mark.skipif(os.name != "nt", reason="native Windows filesystem")
def test_native_windows_conda_and_venv_inventory(tmp_path):
    root = tmp_path.resolve() / "conda"
    meta = root / "conda-meta"
    meta.mkdir(parents=True)
    (meta / "python-3.11.7-build.json").touch()
    child = root / "envs" / "research"
    (child / "Lib" / "site-packages" / "pytest-8.4.2.dist-info").mkdir(parents=True)
    (child / "pyvenv.cfg").write_text("version_info = 3.12.10.final.0")
    result = discover_development_inventory(settings([root], [root]))
    assert result.state == "complete", result
    base, venv = result.environments
    assert base.python_metadata_versions == ["3.11.7"]
    assert venv.kind == "venv" and venv.name == "research"
    assert venv.python_metadata_versions == ["3.12.10"]
    assert venv.pytest_metadata_versions == ["8.4.2"]
    assert str(root) not in result.model_dump_json()


@pytest.mark.skipif(os.name != "nt", reason="native Windows filesystem")
def test_native_windows_inventory_rejects_link_root(tmp_path):
    base = tmp_path.resolve()
    outside = base / "outside"
    outside.mkdir()
    (outside / "pyvenv.cfg").write_text("version = 9.9.9")
    allowed = base / "allowed"
    allowed.mkdir()
    alias = allowed / "alias"
    try:
        alias.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Windows symlink creation unavailable: {exc}")
    result = discover_development_inventory(settings([alias], [allowed]))
    assert result.state == "partial"
    assert result.environments == []


@pytest.mark.skipif(os.name != "nt", reason="native Windows filesystem")
def test_native_windows_inventory_clipped_scan(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "conda"
    meta = root / "conda-meta"
    meta.mkdir(parents=True)
    for i in range(3):
        (meta / f"package-{i}.json").touch()
    monkeypatch.setattr(inventory, "WINDOWS_LIST_LIMIT", 2)
    result = discover_development_inventory(settings([root], [root]))
    assert result.state == "partial" and result.truncated
