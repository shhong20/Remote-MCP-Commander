import os

import pytest

from remote_mcp_commander.agent import development_profile_files as files
from remote_mcp_commander.agent.development_profiles import DevelopmentExecutionProfile

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "O_PATH"),
    reason="Linux metadata handle binding",
)


@pytest.fixture
def declared(tmp_path):
    root = tmp_path.resolve() / "env"
    (root / "bin").mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    p = root / "bin" / "python3.12"
    p.write_bytes(b"fixture only")
    p.chmod(0o700)
    (p.parent / "python").symlink_to(p.name)
    profile = DevelopmentExecutionProfile("research", root, frozenset({"python"}))
    return profile, p, files.inspect_profile_python(profile)


def test_stable_handle_match(declared):
    profile, _, expected = declared
    assert files.verify_profile_file_binding(profile, expected) == "matched_metadata"


def test_missing_snapshot_denied(declared):
    profile, _, _ = declared
    expected = files.PythonFileSnapshot("missing")
    assert files.verify_profile_file_binding(profile, expected) == "stale"


def test_replaced_before_binding(declared):
    profile, p, expected = declared
    replacement = p.with_name("replacement")
    replacement.write_bytes(b"replacement")
    replacement.chmod(0o700)
    replacement.replace(p)
    assert files.verify_profile_file_binding(profile, expected) == "stale"


def test_replaced_while_handle_is_open(declared, monkeypatch):
    profile, p, expected = declared
    original = files.revalidate_profile_python

    def replace_then_check(profile, expected):
        replacement = p.with_name("replacement")
        replacement.write_bytes(b"replacement")
        replacement.chmod(0o700)
        replacement.replace(p)
        return original(profile, expected)

    monkeypatch.setattr(files, "revalidate_profile_python", replace_then_check)
    assert files.verify_profile_file_binding(profile, expected) == "stale"


def test_inode_edit_after_path_check(declared, monkeypatch):
    profile, p, expected = declared
    original = files.revalidate_profile_python

    def check_then_edit(profile, expected):
        result = original(profile, expected)
        p.write_bytes(b"changed in place")
        return result

    monkeypatch.setattr(files, "revalidate_profile_python", check_then_edit)
    assert files.verify_profile_file_binding(profile, expected) == "stale"


@pytest.mark.parametrize("fail", [False, True])
def test_handle_noninheritable_and_closed(declared, monkeypatch, fail):
    profile, _, expected = declared
    original = os.open
    seen = []

    def open_record(name, flags, *args, **kwargs):
        fd = original(name, flags, *args, **kwargs)
        if flags & os.O_PATH and flags & os.O_CLOEXEC:
            assert not os.get_inheritable(fd)
            seen.append(fd)
        return fd

    monkeypatch.setattr(os, "open", open_record)
    if fail:
        def unavailable(*args):
            raise OSError("fixture")
        monkeypatch.setattr(files, "revalidate_profile_python", unavailable)
    assert files.verify_profile_file_binding(profile, expected) == (
        "unavailable" if fail else "matched_metadata"
    )
    assert len(seen) == 1
    with pytest.raises(OSError):
        os.fstat(seen[0])


def test_unsupported_handle_fails_closed(declared, monkeypatch):
    profile, _, expected = declared
    monkeypatch.delattr(os, "O_PATH")
    assert files.verify_profile_file_binding(profile, expected) == "unavailable"
