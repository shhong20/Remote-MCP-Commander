import os

import pytest

from remote_mcp_commander.agent.development_profile_files import inspect_profile_python
from remote_mcp_commander.agent.development_profiles import DevelopmentExecutionProfile

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX filesystem metadata")


@pytest.fixture
def profile(tmp_path):
    root = tmp_path.resolve() / "env"
    (root / "bin").mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    return DevelopmentExecutionProfile("research", root, frozenset({"python", "pytest"}))


def test_regular_python_metadata(profile):
    p = profile.prefix / "bin" / "python"
    p.write_bytes(b"fixture, not an executable program")
    p.chmod(0o700)
    result = inspect_profile_python(profile)
    assert result.state == "verified_metadata"
    assert result.inode == p.stat().st_ino
    assert result.size == p.stat().st_size


def test_conda_local_alias_chain(profile):
    bin_dir = profile.prefix / "bin"
    p = bin_dir / "python3.12"
    p.touch()
    p.chmod(0o700)
    (bin_dir / "python").symlink_to("python3")
    (bin_dir / "python3").symlink_to("python3.12")
    assert inspect_profile_python(profile).inode == p.stat().st_ino


@pytest.mark.parametrize("target", ["/usr/bin/python3", "../python3", "sub/python3", "bash"])
def test_external_or_non_python_alias_rejected(profile, target):
    (profile.prefix / "bin" / "python").symlink_to(target)
    assert inspect_profile_python(profile).state == "unsafe"


def test_alias_loop(profile):
    bin_dir = profile.prefix / "bin"
    (bin_dir / "python").symlink_to("python3")
    (bin_dir / "python3").symlink_to("python")
    assert inspect_profile_python(profile).state == "unsafe"


def test_missing_python(profile):
    assert inspect_profile_python(profile).state == "missing"


@pytest.mark.parametrize("mode", [0o600, 0o777, 0o4700])
def test_unsafe_file_permissions(profile, mode):
    p = profile.prefix / "bin" / "python"
    p.touch()
    p.chmod(mode)
    assert inspect_profile_python(profile).state == "unsafe"


def test_bin_directory_symlink(profile, tmp_path):
    bin_dir = profile.prefix / "bin"
    bin_dir.rmdir()
    bin_dir.symlink_to(tmp_path, target_is_directory=True)
    assert inspect_profile_python(profile).state == "unavailable"


def test_fifo_is_not_opened(profile):
    os.mkfifo(profile.prefix / "bin" / "python")
    assert inspect_profile_python(profile).state == "unsafe"


def test_writable_directory_rejected(profile):
    (profile.prefix / "bin").chmod(0o777)
    assert inspect_profile_python(profile).state == "unsafe"


def test_snapshot_changes_after_replacement(profile):
    p = profile.prefix / "bin" / "python"
    p.touch()
    p.chmod(0o700)
    before = inspect_profile_python(profile)
    q = p.with_name("replacement")
    q.write_bytes(b"replacement")
    q.chmod(0o700)
    q.replace(p)
    after = inspect_profile_python(profile)
    assert before.state == after.state == "verified_metadata"
    assert before.inode != after.inode
