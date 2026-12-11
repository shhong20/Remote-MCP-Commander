import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_trust_paths as trust


def test_disjoint_root_policy():
    a = Path("/fixture/package")
    b = Path("/fixture/runtime")
    trust._disjoint_roots((a, b))
    for other in (a, a / "nested", Path("/fixture/PACKAGE"), a.parent):
        with pytest.raises(PermissionError):
            trust._disjoint_roots((a, other))


@pytest.fixture
def trees(tmp_path):
    if os.name != "nt":
        pytest.skip("native Windows trust path checks")
    import ctypes
    from ctypes import wintypes

    from remote_mcp_commander.agent import windows_credentials as credentials
    from remote_mcp_commander.agent.windows_credential_acl import current_user_sid

    root = tmp_path.resolve() / "protected"
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateDirectoryW
    create.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
    create.restype = wintypes.BOOL
    with credentials._private_security(current_user_sid()) as attributes:
        if not create(str(root), ctypes.byref(attributes)):
            raise ctypes.WinError(ctypes.get_last_error())
    paths = tuple(root / name for name in ("package", "runtime", "package-keys", "runtime-keys"))
    for path in paths:
        credentials.create_private_directory(path)
        credentials.create_windows_token(path / "fixture", "test-credential-not-real-12345678")
    return paths


def test_native_protected_trees(trees):
    result = trust.inspect_trust_inputs(*trees)
    assert result.directories == 4 and result.files == 4


def test_native_nested_trust_root_rejected(trees):
    with pytest.raises(PermissionError):
        trust.inspect_trust_inputs(trees[0], trees[1], trees[0], trees[3])


def test_native_hardlink_rejected(trees):
    os.link(trees[0] / "fixture", trees[1] / "hard")
    with pytest.raises(PermissionError):
        trust.inspect_trust_inputs(*trees)


def test_native_membership_change_rejected(trees):
    from remote_mcp_commander.agent import windows_credentials as credentials

    with pytest.raises(PermissionError):
        with trust.verified_trust_inputs(*trees):
            credentials.create_private_directory(trees[0] / "new")


def test_native_unprotected_file_rejected(trees):
    # The private parent has no inheritable ACE. Explicit protected security
    # is required on the new file even if the default DACL is restrictive.
    (trees[0] / "unprotected").write_bytes(b"fixture")
    with pytest.raises(PermissionError):
        trust.inspect_trust_inputs(*trees)


def test_native_entry_bound(trees, monkeypatch):
    monkeypatch.setattr(trust, "_MAX_ENTRIES", 3)
    with pytest.raises(PermissionError):
        trust.inspect_trust_inputs(*trees)
