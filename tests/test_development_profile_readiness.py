import json
import os

import pytest

from remote_mcp_commander.agent import development_profile_readiness as readiness
from remote_mcp_commander.config import Settings

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "O_PATH"),
    reason="Linux profile readiness",
)


@pytest.fixture
def settings(tmp_path):
    root = tmp_path.resolve() / "env"
    (root / "bin").mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    python = root / "bin" / "python3.12"
    python.write_bytes(b"inert fixture")
    python.chmod(0o700)
    python.with_name("python").symlink_to(python.name)
    site = root / "lib/python3.12/site-packages"
    site.mkdir(parents=True)
    for p in (root / "lib", site.parent, site):
        p.chmod(0o700)
    (site / "pytest-8.4.2.dist-info").mkdir(mode=0o700)
    (site / "pytest").mkdir(mode=0o700)
    (site / "pytest/__init__.py").touch(mode=0o600)
    return Settings(
        _env_file=None, agent_id="fixture", operation_mode="personal",
        allowed_roots_json=json.dumps([str(root)]),
        development_execution_profiles_json=json.dumps({
            "research": {"prefix": str(root), "tools": ["python", "pytest"]},
        }),
    ), root


@pytest.mark.parametrize("tool", ["python", "pytest"])
def test_metadata_ready(settings, tool):
    s, _ = settings
    result = readiness.inspect_version_probe(s, "research", tool)
    assert result.state == "metadata_ready"
    assert len(result.snapshot_sha256) == 64
    assert result.python_minor_hint == "3.12"
    assert result.pytest_version_hint == ("8.4.2" if tool == "pytest" else None)
    assert result == readiness.inspect_version_probe(s, "research", tool)


def test_distinct_tool_binding(settings):
    s, _ = settings
    assert readiness.inspect_version_probe(s, "research", "python").snapshot_sha256 != (
        readiness.inspect_version_probe(s, "research", "pytest").snapshot_sha256
    )


def test_replaced_file_changes_digest(settings):
    s, root = settings
    before = readiness.inspect_version_probe(s, "research", "python")
    (root / "bin/python3.12").write_bytes(b"changed")
    after = readiness.inspect_version_probe(s, "research", "python")
    assert before.snapshot_sha256 != after.snapshot_sha256


def test_unregistered_denied(settings):
    s, _ = settings
    assert readiness.inspect_version_probe(s, "other", "python").state == (
        "profile_not_registered"
    )


def test_missing_package_denied(settings):
    s, root = settings
    (root / "lib/python3.12/site-packages/pytest/__init__.py").unlink()
    result = readiness.inspect_version_probe(s, "research", "pytest")
    assert result.state == "pytest_missing"
    assert result.snapshot_sha256 is None


def test_binding_failure_denied(settings, monkeypatch):
    s, _ = settings
    monkeypatch.setattr(readiness, "verify_profile_file_binding", lambda *a: "stale")
    result = readiness.inspect_version_probe(s, "research", "python")
    assert result.state == "binding_stale"
    assert result.snapshot_sha256 is None
