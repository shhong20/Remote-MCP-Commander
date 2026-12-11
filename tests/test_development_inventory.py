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


def test_venv_version_and_pytest_dist_info(tmp_path):
    root = tmp_path.resolve()
    (root / "pyvenv.cfg").write_text("home = /private/base\nversion = 3.12.10\n")
    site = root / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    (site / "pytest-8.3.5.dist-info").mkdir()
    (site / "pytest-9.9.9.dist-info").symlink_to(site, target_is_directory=True)
    result = inventory.discover_development_inventory(settings([root], [root]))
    item = result.environments[0]
    assert result.state == "complete"
    assert item.python_metadata_versions == ["3.12.10"]
    assert item.pytest_metadata_versions == ["8.3.5"]
    assert "/private/base" not in result.model_dump_json()


def test_conda_pip_pytest_metadata_combined(tmp_path):
    root = tmp_path.resolve()
    (root / "conda-meta").mkdir()
    (root / "conda-meta" / "pytest-8.0.0-build.json").touch()
    site = root / "lib" / "python3.12" / "site-packages"
    (site / "pytest-8.3.5.dist-info").mkdir(parents=True)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.environments[0].pytest_metadata_versions == ["8.0.0", "8.3.5"]
    assert result.state == "partial"
    assert not result.truncated


def test_oversize_venv_metadata_is_partial(tmp_path):
    root = tmp_path.resolve()
    (root / "pyvenv.cfg").write_text("x" * (inventory.MAX_CFG_BYTES + 1))
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "partial"
    assert result.environments[0].python_metadata_versions == []


def test_venv_library_symlink_not_followed(tmp_path):
    root = tmp_path.resolve() / "venv"
    root.mkdir()
    (root / "pyvenv.cfg").touch()
    outside = tmp_path.resolve() / "outside"
    (outside / "python3.12" / "site-packages" / "pytest-8.0.0.dist-info").mkdir(parents=True)
    (root / "lib").symlink_to(outside, target_is_directory=True)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "partial"
    assert result.environments[0].pytest_metadata_versions == []


def test_large_site_packages_uses_separate_metadata_budget(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    (root / "pyvenv.cfg").write_text("version = 3.12.12")
    site = root / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    for i in range(730):
        (site / f"package_{i}").mkdir()
    (site / "pytest-8.4.2.dist-info").mkdir()
    monkeypatch.setattr(inventory, "MAX_ENTRIES", 8)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "complete"
    assert result.environments[0].pytest_metadata_versions == ["8.4.2"]


def test_metadata_budget_is_bounded_and_marks_partial(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    (root / "conda-meta").mkdir()
    for i in range(8):
        (root / "conda-meta" / f"package-{i}.json").touch()
    monkeypatch.setattr(inventory, "MAX_METADATA_ENTRIES", 4)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "partial"
    assert result.truncated


def test_metadata_budget_shared_across_environments(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    (root / "conda-meta").mkdir()
    for name in ("a", "b"):
        meta = root / "envs" / name / "conda-meta"
        meta.mkdir(parents=True)
        (meta / "python-3.12.12-build.json").touch()
    monkeypatch.setattr(inventory, "MAX_TOTAL_METADATA_ENTRIES", 1)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "partial"
    assert result.truncated
    assert len(result.environments) == 3
    assert result.environments[1].python_metadata_versions == ["3.12.12"]
    assert result.environments[2].python_metadata_versions == []


def test_large_lib_directory_uses_targeted_python_lookup(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    (root / "pyvenv.cfg").write_text("version = 3.12.12")
    lib = root / "lib"
    lib.mkdir()
    for i in range(30):
        (lib / f"unrelated_{i}").mkdir()
    site = lib / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    (site / "pytest-8.4.2.dist-info").mkdir()
    monkeypatch.setattr(inventory, "MAX_ENTRIES", 4)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "complete"
    assert result.environments[0].pytest_metadata_versions == ["8.4.2"]



@pytest.mark.parametrize(
    ("metadata", "versions", "state"),
    [
        ("version_info = 3.12.10.final.0", ["3.12.10"], "complete"),
        ("version_info = 3.12.10", ["3.12.10"], "complete"),
        ("version = 3.12.10\nversion_info = 3.12.10.final.0", ["3.12.10"], "complete"),
        ("version = 3.12.10\nversion_info = 3.11.7.final.0", ["3.11.7", "3.12.10"], "partial"),
        ("version_info = 3.13.0.candidate.1", [], "partial"),
        ("version_info = /untrusted/path", [], "partial"),
        ("version = 3.12.10\nversion_info = invalid", ["3.12.10"], "partial"),
    ],
)
def test_venv_version_marker_formats(tmp_path, metadata, versions, state):
    root = tmp_path.resolve()
    (root / "pyvenv.cfg").write_text(metadata)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == state
    assert result.environments[0].python_metadata_versions == versions
    assert "/untrusted/path" not in result.model_dump_json()


def test_conda_conflicting_python_versions_are_partial(tmp_path):
    root = tmp_path.resolve()
    meta = root / "conda-meta"
    meta.mkdir()
    for version in ("3.11.7", "3.12.10"):
        (meta / f"python-{version}-build.json").touch()
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "partial"
    assert not result.truncated
    assert result.unreadable_count == 0
    assert result.environments[0].python_metadata_versions == ["3.11.7", "3.12.10"]


def test_conda_matching_pip_and_conda_versions_are_not_conflicts(tmp_path):
    root = tmp_path.resolve()
    meta = root / "conda-meta"
    meta.mkdir()
    (meta / "python-3.12.10-build.json").touch()
    (meta / "pytest-8.4.2-build.json").touch()
    (root / "lib/python3.12/site-packages/pytest-8.4.2.dist-info").mkdir(parents=True)
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "complete"
    assert result.environments[0].pytest_metadata_versions == ["8.4.2"]


def test_conda_without_python_is_a_valid_environment(tmp_path):
    root = tmp_path.resolve()
    (root / "conda-meta").mkdir()
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "complete"
    assert result.environments[0].python_metadata_versions == []


def test_venv_conflicting_versions_are_not_scan_truncation(tmp_path):
    root = tmp_path.resolve()
    (root / "pyvenv.cfg").write_text("version = 3.12.10\nversion_info = 3.11.7.final.0")
    result = inventory.discover_development_inventory(settings([root], [root]))
    assert result.state == "partial"
    assert not result.truncated
    assert result.unreadable_count == 0
