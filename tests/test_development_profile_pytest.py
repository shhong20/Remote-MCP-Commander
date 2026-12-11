import os
from dataclasses import replace

import pytest

from remote_mcp_commander.agent import development_profile_files as files
from remote_mcp_commander.agent.development_profiles import DevelopmentExecutionProfile

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX filesystem metadata")


@pytest.fixture
def profile(tmp_path):
    root = tmp_path.resolve() / "env"
    (root / "bin").mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    return DevelopmentExecutionProfile("research", root, frozenset({"python", "pytest"}))


def prepare(profile, version="3.12", pytest_version="8.4.2"):
    root = profile.prefix
    p = root / "bin" / ("python" + version)
    p.touch()
    p.chmod(0o700)
    (root / "bin" / "python").symlink_to(p.name)
    site = root / "lib" / ("python" + version) / "site-packages"
    site.mkdir(parents=True)
    for path in (root / "lib", site.parent, site):
        path.chmod(0o700)
    dist = site / f"pytest-{pytest_version}.dist-info"
    dist.mkdir(mode=0o700)
    pkg = site / "pytest"
    pkg.mkdir(mode=0o700)
    (pkg / "__init__.py").write_text("raise RuntimeError('must never import')")
    (pkg / "__init__.py").chmod(0o600)
    return site


def test_matching_pytest_metadata(profile):
    prepare(profile)
    result = files.inspect_profile_pytest(profile)
    assert result.state == "matched_metadata"
    assert result.versions == ("8.4.2",)
    assert result.python.python_minor == "3.12"


def test_different_python_minor_not_matched(profile):
    site = prepare(profile)
    site.parent.rename(site.parent.with_name("python3.11"))
    assert files.inspect_profile_pytest(profile).state == "missing"


def test_plain_python_version_unknown(profile):
    p = profile.prefix / "bin" / "python"
    p.touch()
    p.chmod(0o700)
    assert files.inspect_profile_pytest(profile).state == "python_version_unknown"


def test_pytest_not_registered(profile):
    prepare(profile)
    assert files.inspect_profile_pytest(
        replace(profile, tools=frozenset({"python"})),
    ).state == "not_registered"


def test_conflicting_versions(profile):
    site = prepare(profile)
    (site / "pytest-9.0.0.dist-info").mkdir(mode=0o700)
    assert files.inspect_profile_pytest(profile).state == "ambiguous"


def test_dist_info_external_symlink(profile, tmp_path):
    site = prepare(profile)
    dist = site / "pytest-8.4.2.dist-info"
    dist.rmdir()
    dist.symlink_to(tmp_path, target_is_directory=True)
    assert files.inspect_profile_pytest(profile).state == "unsafe"


def test_missing_package_marker(profile):
    site = prepare(profile)
    (site / "pytest" / "__init__.py").unlink()
    assert files.inspect_profile_pytest(profile).state == "missing"


def test_scan_budget_fail_closed(profile, monkeypatch):
    prepare(profile)
    monkeypatch.setattr(files, "MAX_METADATA_ENTRIES", 1)
    assert files.inspect_profile_pytest(profile).state == "partial"
