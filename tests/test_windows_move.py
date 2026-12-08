import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_move
from remote_mcp_commander.agent.windows_file_handles import open_verified_file
from remote_mcp_commander.agent.windows_move import move_verified_windows_file
from remote_mcp_commander.agent.windows_security_metadata import security_descriptor_sddl


def test_move_requires_maintenance_and_same_directory(tmp_path: Path) -> None:
    source = r"C:\workspace\original.txt"
    target = r"C:\workspace\other\moved.txt"
    with pytest.raises(PermissionError, match="maintenance"):
        move_verified_windows_file(source, target, tmp_path, expected_sha256="a" * 64)
    with pytest.raises(PermissionError, match="same directory"):
        move_verified_windows_file(
            source, target, tmp_path, expected_sha256="a" * 64, exclusive_maintenance=True,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows native move")
def test_move_preserves_file_identity_and_security(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "원본.bin"
    target = root / "이동.bin"
    data = b"\x00\xff" * 150000
    source.write_bytes(data)
    with open_verified_file(str(source), root) as (_, handle, _, before, _):
        security = security_descriptor_sddl(handle)
    result = move_verified_windows_file(
        str(source), str(target), root, expected_sha256=hashlib.sha256(data).hexdigest(),
        exclusive_maintenance=True,
    )
    assert not source.exists() and target.read_bytes() == data
    with open_verified_file(str(target), root) as (_, handle, _, after, _):
        assert after == before
        assert security_descriptor_sddl(handle) == security
    assert result.file_index == str(before.index)
    assert result.volume == before.volume


@pytest.mark.skipif(os.name != "nt", reason="Windows native move")
def test_move_rejects_stale_hash_existing_target_and_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    source.write_bytes(b"original")
    target = root / "target.txt"
    digest = hashlib.sha256(b"original").hexdigest()
    with pytest.raises(ValueError, match="SHA-256"):
        move_verified_windows_file(
            str(source), str(target), root, expected_sha256="0" * 64,
            exclusive_maintenance=True,
        )
    assert not target.exists()
    target.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        move_verified_windows_file(
            str(source), str(target), root, expected_sha256=digest, exclusive_maintenance=True,
        )
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"original")
    with pytest.raises(PermissionError):
        move_verified_windows_file(
            str(outside), str(tmp_path / "elsewhere.txt"), root,
            expected_sha256=digest, exclusive_maintenance=True,
        )
    assert source.read_bytes() == b"original"
    assert target.read_bytes() == b"existing"
    assert outside.read_bytes() == b"original"


@pytest.mark.skipif(os.name != "nt", reason="Windows native move")
def test_move_rejects_late_target(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    target = root / "target.txt"
    source.write_bytes(b"original")
    real = windows_move._rename_no_replace

    def late_target(kernel, handle, path):
        target.write_bytes(b"late")
        real(kernel, handle, path)

    monkeypatch.setattr(windows_move, "_rename_no_replace", late_target)
    with pytest.raises(OSError):
        move_verified_windows_file(
            str(source), str(target), root,
            expected_sha256=hashlib.sha256(b"original").hexdigest(), exclusive_maintenance=True,
        )
    assert source.read_bytes() == b"original"
    assert target.read_bytes() == b"late"


@pytest.mark.skipif(os.name != "nt", reason="Windows native move")
def test_move_rejects_hardlinked_source(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    source.write_bytes(b"original")
    os.link(source, root / "alias.txt")
    target = root / "target.txt"
    with pytest.raises(PermissionError):
        move_verified_windows_file(
            str(source), str(target), root,
            expected_sha256=hashlib.sha256(b"original").hexdigest(), exclusive_maintenance=True,
        )
    assert not target.exists() and source.read_bytes() == b"original"
