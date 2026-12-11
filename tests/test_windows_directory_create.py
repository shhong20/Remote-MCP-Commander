import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_directory_create as engine
from remote_mcp_commander.agent.windows_directory_create import (
    _validate_directory_target,
    create_verified_windows_directory,
)
from remote_mcp_commander.agent.windows_file_handles import (
    _identity,
    _kernel32,
    _open_handle,
)
from remote_mcp_commander.agent.windows_security_metadata import security_descriptor_sddl


def test_directory_create_requires_explicit_maintenance(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="maintenance"):
        create_verified_windows_directory(r"C:\workspace\folder", tmp_path)


@pytest.mark.parametrize("raw", [
    "C:\\",
    r"C:\workspace\.remote-mcp-stage-folder",
    r"C:\workspace\..\outside",
    r"\\server\share\folder",
    r"C:\workspace\folder:stream",
])
def test_invalid_directory_target(raw: str) -> None:
    with pytest.raises((PermissionError, ValueError)):
        _validate_directory_target(raw)


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory creation")
def test_create_unicode_directory_and_verify_identity(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    parent = root / "parent"
    parent.mkdir(parents=True)
    target = parent / "새 폴더"
    result = create_verified_windows_directory(str(target), root, exclusive_maintenance=True)
    assert target.is_dir() and list(target.iterdir()) == []
    kernel = _kernel32()
    with _open_handle(kernel, target, directory=True, read_security=True) as handle:
        identity = _identity(kernel, handle)
        assert result.volume == identity.volume
        assert result.file_index == str(identity.index)
        assert result.security_sha256 == hashlib.sha256(
            security_descriptor_sddl(handle).encode(),
        ).hexdigest()


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory creation")
def test_create_refuses_existing_file_directory_and_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    existing = root / "existing"
    existing.mkdir()
    marker = existing / "marker.txt"
    marker.write_bytes(b"preserve")
    file = root / "file.txt"
    file.write_bytes(b"preserve")
    for target in (existing, file):
        with pytest.raises(FileExistsError):
            create_verified_windows_directory(str(target), root, exclusive_maintenance=True)
    outside = tmp_path / "outside"
    with pytest.raises(PermissionError, match="outside"):
        create_verified_windows_directory(str(outside), root, exclusive_maintenance=True)
    with pytest.raises(FileNotFoundError):
        create_verified_windows_directory(
            str(root / "missing" / "child"), root, exclusive_maintenance=True,
        )
    assert marker.read_bytes() == file.read_bytes() == b"preserve"
    assert not outside.exists() and not (root / "missing").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory creation")
def test_create_refuses_late_target(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "late"
    real = engine._create_new_directory

    def collide(kernel, path):
        path.mkdir()
        (path / "marker.txt").write_bytes(b"late arrival")
        real(kernel, path)

    monkeypatch.setattr(engine, "_create_new_directory", collide)
    with pytest.raises(OSError):
        create_verified_windows_directory(str(target), root, exclusive_maintenance=True)
    assert (target / "marker.txt").read_bytes() == b"late arrival"


@pytest.mark.skipif(os.name != "nt", reason="Windows uncertain directory creation")
def test_post_create_failure_never_deletes_target(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "created"
    real = engine._create_new_directory

    def uncertain(kernel, path):
        real(kernel, path)
        raise OSError("simulated post-create failure")

    monkeypatch.setattr(engine, "_create_new_directory", uncertain)
    with pytest.raises(OSError, match="simulated"):
        create_verified_windows_directory(str(target), root, exclusive_maintenance=True)
    assert target.is_dir()
