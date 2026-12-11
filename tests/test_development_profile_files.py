import os

import pytest

from remote_mcp_commander.agent import development_profile_files as files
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


def test_stable_snapshot_revalidates(profile):
    p = profile.prefix / "bin" / "python"
    p.write_bytes(b"fixture")
    p.chmod(0o700)
    snapshot = inspect_profile_python(profile)
    assert files.revalidate_profile_python(profile, snapshot)
    # Access time is not part of file identity.
    info = p.stat()
    os.utime(p, ns=(info.st_atime_ns + 1000000, info.st_mtime_ns))
    # utime also changes ctime, so the old evidence is conservatively stale.
    assert not files.revalidate_profile_python(profile, snapshot)


def test_same_inode_in_place_change_rejected(profile):
    p = profile.prefix / "bin" / "python"
    p.write_bytes(b"original")
    p.chmod(0o700)
    snapshot = inspect_profile_python(profile)
    p.write_bytes(b"modified")
    assert p.stat().st_ino == snapshot.inode
    assert not files.revalidate_profile_python(profile, snapshot)


def test_alias_recreated_to_same_target_rejected(profile):
    p = profile.prefix / "bin" / "python3.12"
    p.touch()
    p.chmod(0o700)
    alias = p.with_name("python")
    alias.symlink_to(p.name)
    snapshot = inspect_profile_python(profile)
    replacement = p.with_name("new_alias")
    replacement.symlink_to(p.name)
    replacement.replace(alias)
    assert inspect_profile_python(profile).inode == snapshot.inode
    assert not files.revalidate_profile_python(profile, snapshot)


def test_bin_replacement_with_same_target_inode_rejected(profile):
    bin_dir = profile.prefix / "bin"
    p = bin_dir / "python"
    p.touch()
    p.chmod(0o700)
    snapshot = inspect_profile_python(profile)
    old = bin_dir.with_name("old-bin")
    bin_dir.rename(old)
    bin_dir.mkdir(mode=0o700)
    os.link(old / "python", p)
    assert p.stat().st_ino == snapshot.inode
    assert not files.revalidate_profile_python(profile, snapshot)


def test_path_replaced_between_inspections(profile, monkeypatch):
    p = profile.prefix / "bin" / "python"
    p.touch()
    p.chmod(0o700)
    original = files._inspect_python_at
    calls = 0

    def inspect_then_swap(root, bin_fd):
        nonlocal calls
        result = original(root, bin_fd)
        calls += 1
        if calls == 1:
            replacement = p.with_name("replacement")
            replacement.write_bytes(b"new")
            replacement.chmod(0o700)
            replacement.replace(p)
        return result

    monkeypatch.setattr(files, "_inspect_python_at", inspect_then_swap)
    assert inspect_profile_python(profile).state == "unsafe"


def test_missing_snapshot_cannot_be_revalidated(profile):
    assert not files.revalidate_profile_python(profile, inspect_profile_python(profile))
