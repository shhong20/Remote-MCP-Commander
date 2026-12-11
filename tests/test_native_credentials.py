import os
import tempfile
from pathlib import Path

import pytest

from remote_mcp_commander.agent import native_credentials as credentials
from remote_mcp_commander.agent.windows_credential_acl import (
    current_user_sid,
    require_private_sddl,
)

_TOKEN = "test-credential-not-real-12345678"
_SID = "S-1-5-21-123-456-789-1001"


@pytest.mark.parametrize("value", ["", "too short", "x\n" * 30, "x" * 513, "한글"])
def test_invalid_credential_format(value):
    with pytest.raises(ValueError, match="invalid credential format"):
        credentials.encode_token(value)


def test_private_dacl():
    require_private_sddl(f"O:{_SID}G:SYD:P(A;;FA;;;{_SID})(A;;FA;;;SY)(A;;FA;;;BA)", _SID)


@pytest.mark.parametrize("sddl", [
    f"O:{_SID}G:SYD:(A;;FA;;;{_SID})",
    f"O:SYG:SYD:P(A;;FA;;;{_SID})",
    f"O:{_SID}G:SYD:P(A;;FA;;;{_SID})(A;;FR;;;WD)",
    f"O:{_SID}G:SYD:P(A;ID;FA;;;{_SID})",
    f"O:{_SID}G:SYD:P(A;;FA;;;SY)",
    f"O:{_SID}G:SYD:NO_ACCESS_CONTROL",
])
def test_unsafe_dacl_rejected(sddl):
    with pytest.raises(PermissionError):
        require_private_sddl(sddl, _SID)


@pytest.mark.skipif(os.name != "nt", reason="native Windows process token")
def test_real_current_user_sid():
    assert current_user_sid().startswith("S-1-")


@pytest.fixture
def private_parent():
    if os.name != "posix" or os.getuid() == 0:
        pytest.skip("ordinary POSIX user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as root:
        parent = Path(root)
        parent.chmod(0o700)
        yield parent


def test_create_read_and_no_replace(private_parent):
    path = private_parent / "agent-token"
    credentials.create_posix_token(path, _TOKEN)
    assert path.stat().st_mode & 0o777 == 0o600
    assert credentials.read_posix_token(path) == _TOKEN
    with pytest.raises(FileExistsError):
        credentials.create_posix_token(path, "different-token-123456789")
    assert credentials.read_posix_token(path) == _TOKEN
    assert list(private_parent.iterdir()) == [path]


def test_symlink_and_hardlink_denied(private_parent):
    path = private_parent / "agent-token"
    credentials.create_posix_token(path, _TOKEN)
    link = private_parent / "link"
    link.symlink_to(path)
    with pytest.raises(OSError):
        credentials.read_posix_token(link)
    with pytest.raises(FileExistsError):
        credentials.create_posix_token(link, _TOKEN)
    hard = private_parent / "hard"
    os.link(path, hard)
    with pytest.raises(PermissionError):
        credentials.read_posix_token(path)


def test_insecure_parent_and_file_denied(private_parent):
    path = private_parent / "agent-token"
    private_parent.chmod(0o755)
    with pytest.raises(PermissionError):
        credentials.create_posix_token(path, _TOKEN)
    private_parent.chmod(0o700)
    credentials.create_posix_token(path, _TOKEN)
    path.chmod(0o644)
    with pytest.raises(PermissionError):
        credentials.read_posix_token(path)


def test_symlink_ancestor_denied(private_parent):
    child = private_parent / "child"
    child.mkdir(mode=0o700)
    alias = private_parent / "alias"
    alias.symlink_to(child, target_is_directory=True)
    with pytest.raises(OSError):
        credentials.create_posix_token(alias / "agent-token", _TOKEN)
    assert not list(child.iterdir())


def test_create_private_child_and_preflight(private_parent):
    child = private_parent / "config"
    credentials.create_private_directory(child)
    assert child.stat().st_mode & 0o777 == 0o700
    with pytest.raises(FileExistsError):
        credentials.create_private_directory(child)
    target = child / "agent-token"
    credentials.require_new_token_destination(target)
    assert not target.exists()
    credentials.create_posix_token(target, _TOKEN)
    with pytest.raises(FileExistsError):
        credentials.require_new_token_destination(target)
    assert credentials.read_posix_token(target) == _TOKEN


def test_sddl_alias_must_resolve_to_exact_user(monkeypatch):
    from remote_mcp_commander.agent import windows_credential_acl as acl

    admin = "S-1-5-21-123-456-789-500"
    monkeypatch.setattr(acl, "_resolve_owner_alias", lambda alias: admin)
    descriptor = "O:LAG:SYD:P(A;;FA;;;LA)(A;;FA;;;SY)(A;;FA;;;BA)"
    require_private_sddl(descriptor, admin)
    with pytest.raises(PermissionError):
        require_private_sddl(descriptor, "S-1-5-21-999-456-789-500")
