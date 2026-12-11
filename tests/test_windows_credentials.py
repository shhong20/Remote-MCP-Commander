import ctypes
import os
from ctypes import wintypes

import pytest

from remote_mcp_commander.agent import windows_credentials as credentials
from remote_mcp_commander.agent.windows_credential_acl import (
    current_user_sid,
    inspect_windows_token_acl,
)

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows credential storage")
_TOKEN = "test-credential-not-real-12345678"


@pytest.fixture
def private_parent(tmp_path):
    # Create only a test fixture with an explicit protected DACL, never
    # edit the inherited ACL of a pre-existing directory.
    parent = tmp_path.resolve() / "private"
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateDirectoryW
    create.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
    create.restype = wintypes.BOOL
    with credentials._private_security(current_user_sid()) as attributes:
        if not create(str(parent), ctypes.byref(attributes)):
            raise ctypes.WinError(ctypes.get_last_error())
    return parent


def test_create_read_and_no_replace(private_parent):
    target = private_parent / "agent-token"
    credentials.create_windows_token(target, _TOKEN)
    inspect_windows_token_acl(target)
    assert credentials.read_windows_token(target) == _TOKEN
    with pytest.raises(FileExistsError):
        credentials.create_windows_token(target, "different-token-123456789")
    assert credentials.read_windows_token(target) == _TOKEN
    assert list(private_parent.iterdir()) == [target]


def test_unprotected_parent_denied(tmp_path):
    target = tmp_path.resolve() / "agent-token"
    with pytest.raises(PermissionError):
        credentials.create_windows_token(target, _TOKEN)
    assert not target.exists()


def test_hardlink_denied(private_parent):
    target = private_parent / "agent-token"
    credentials.create_windows_token(target, _TOKEN)
    os.link(target, private_parent / "hard")
    with pytest.raises(PermissionError):
        credentials.read_windows_token(target)


def test_invalid_token_leaves_no_file(private_parent):
    with pytest.raises(ValueError):
        credentials.create_windows_token(private_parent / "agent-token", "invalid")
    assert not list(private_parent.iterdir())


def test_publication_failure_cleans_stage(private_parent, monkeypatch):
    target = private_parent / "agent-token"

    def collide(kernel, handle, path):
        assert path == target
        raise FileExistsError("simulated concurrent destination")

    monkeypatch.setattr(credentials, "_publish", collide)
    with pytest.raises(FileExistsError):
        credentials.create_windows_token(target, _TOKEN)
    assert not list(private_parent.iterdir())


def test_create_private_child_and_preflight(private_parent):
    child = private_parent / "config"
    credentials.create_private_directory(child)
    with pytest.raises(OSError):
        credentials.create_private_directory(child)
    target = child / "agent-token"
    credentials.require_new_token_destination(target)
    assert not target.exists()
    credentials.create_windows_token(target, _TOKEN)
    with pytest.raises(FileExistsError):
        credentials.require_new_token_destination(target)
    assert credentials.read_windows_token(target) == _TOKEN
