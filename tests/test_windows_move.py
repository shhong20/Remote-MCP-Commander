import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_move
from remote_mcp_commander.agent.windows_file_handles import open_verified_file
from remote_mcp_commander.agent.windows_move import move_verified_windows_file
from remote_mcp_commander.agent.windows_move_plan import plan_windows_file_move
from remote_mcp_commander.agent.windows_security_metadata import security_descriptor_sddl
from remote_mcp_commander.protocol import WindowsFileMovePlanRequest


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


@pytest.mark.skipif(os.name != "nt", reason="Windows cross-directory move")
def test_cross_directory_move_preserves_identity(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    left = root / "left"
    right = root / "right"
    left.mkdir(parents=True)
    right.mkdir()
    source = left / "원본.txt"
    target = right / "이동.txt"
    source.write_bytes(b"original")
    with open_verified_file(str(source), root) as (_, handle, _, before, _):
        security = security_descriptor_sddl(handle)
    options = dict(
        expected_sha256=hashlib.sha256(b"original").hexdigest(), exclusive_maintenance=True,
    )
    with pytest.raises(PermissionError, match="same directory"):
        move_verified_windows_file(str(source), str(target), root, **options)
    move_verified_windows_file(
        str(source), str(target), root, allow_cross_directory=True, **options,
    )
    assert not source.exists() and target.read_bytes() == b"original"
    with open_verified_file(str(target), root) as (_, handle, _, after, _):
        assert after == before
        assert security_descriptor_sddl(handle) == security


@pytest.mark.skipif(os.name != "nt", reason="Windows cross-directory move")
def test_cross_directory_security_mismatch_rejects_before_rename(
    monkeypatch, tmp_path: Path,
) -> None:
    root = tmp_path / "workspace"
    left = root / "left"
    right = root / "right"
    left.mkdir(parents=True)
    right.mkdir()
    source = left / "original.txt"
    target = right / "moved.txt"
    source.write_bytes(b"original")
    kernel = windows_move._kernel32()
    real = windows_move.security_descriptor_sddl

    def different_security(handle):
        value = real(handle)
        if windows_move._final_path(kernel, handle).parts == right.resolve().parts:
            return value + "-different-test-descriptor"
        return value

    monkeypatch.setattr(windows_move, "security_descriptor_sddl", different_security)
    with pytest.raises(PermissionError, match="descriptors differ"):
        move_verified_windows_file(
            str(source), str(target), root,
            expected_sha256=hashlib.sha256(b"original").hexdigest(),
            exclusive_maintenance=True, allow_cross_directory=True,
        )
    assert source.read_bytes() == b"original" and not target.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows cross-directory move")
def test_cross_directory_move_denies_different_depth_and_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    left = root / "left"
    nested = left / "nested"
    nested.mkdir(parents=True)
    source = left / "original.txt"
    source.write_bytes(b"original")
    options = dict(
        expected_sha256=hashlib.sha256(b"original").hexdigest(),
        exclusive_maintenance=True, allow_cross_directory=True,
    )
    with pytest.raises(PermissionError, match="depth"):
        move_verified_windows_file(str(source), str(nested / "moved.txt"), root, **options)
    with pytest.raises(PermissionError, match="outside"):
        move_verified_windows_file(str(source), str(tmp_path / "moved.txt"), root, **options)
    assert source.read_bytes() == b"original"
    assert not (nested / "moved.txt").exists()
    assert not (tmp_path / "moved.txt").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows cross-directory move")
def test_cross_directory_move_refuses_late_target(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    left = root / "left"
    right = root / "right"
    left.mkdir(parents=True)
    right.mkdir()
    source = left / "original.txt"
    target = right / "moved.txt"
    source.write_bytes(b"original")
    real = windows_move._rename_no_replace

    def late_target(kernel, handle, path):
        target.write_bytes(b"late")
        real(kernel, handle, path)

    monkeypatch.setattr(windows_move, "_rename_no_replace", late_target)
    with pytest.raises(OSError):
        move_verified_windows_file(
            str(source), str(target), root,
            expected_sha256=hashlib.sha256(b"original").hexdigest(),
            exclusive_maintenance=True, allow_cross_directory=True,
        )
    assert source.read_bytes() == b"original"
    assert target.read_bytes() == b"late"


def test_move_plan_is_read_only_opt_in():
    from remote_mcp_commander.agent.capabilities import native_file_request_allowed

    for family in ("windows", "linux", "darwin"):
        for verified in (False, True):
            for enabled in (False, True):
                options = dict(
                    family=family, verified_read_enabled=verified,
                    directory_plan_enabled=enabled,
                )
                assert native_file_request_allowed(
                    "file_windows_move_plan_request", **options,
                ) == (family == "windows" and verified and enabled)
                assert not native_file_request_allowed(
                    "file_windows_move_execute_request", **options,
                )


@pytest.mark.skipif(os.name != "nt", reason="Windows native move plan")
def test_move_plan_never_changes_files(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "원본.txt"
    target = root / "변경.txt"
    source.write_bytes(b"original")
    request = WindowsFileMovePlanRequest(
        request_id="plan", source=str(source), destination=str(target),
        expected_sha256=hashlib.sha256(b"original").hexdigest(),
    )
    assert plan_windows_file_move(request, roots=[root]).rejected
    result = plan_windows_file_move(request, roots=[root], enabled=True)
    assert not result.rejected, result.error
    assert result.size == 8 and result.plan_sha256
    again = plan_windows_file_move(request, roots=[root], enabled=True)
    assert again.plan_sha256 == result.plan_sha256
    other = request.model_copy(update={"destination": str(root / "other.txt")})
    changed = plan_windows_file_move(other, roots=[root], enabled=True)
    assert changed.plan_sha256 and changed.plan_sha256 != result.plan_sha256
    assert source.read_bytes() == b"original" and not target.exists()
    stale = request.model_copy(update={"expected_sha256": "0" * 64})
    assert plan_windows_file_move(stale, roots=[root], enabled=True).rejected
    target.write_bytes(b"existing")
    assert plan_windows_file_move(request, roots=[root], enabled=True).rejected
    assert target.read_bytes() == b"existing"
    target.unlink()
    os.link(source, root / "alias.txt")
    assert plan_windows_file_move(request, roots=[root], enabled=True).rejected
    assert source.read_bytes() == b"original" and not target.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows native move plan")
def test_move_plan_rejects_cross_directory_and_reserved_names(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    source.write_bytes(b"original")
    other = root / "other"
    other.mkdir()
    for target in (other / "target.txt", root / ".remote-mcp-stage-fake.tmp"):
        request = WindowsFileMovePlanRequest(
            request_id="plan", source=str(source), destination=str(target),
            expected_sha256=hashlib.sha256(b"original").hexdigest(),
        )
        result = plan_windows_file_move(request, roots=[root], enabled=True)
        assert result.rejected and result.plan_sha256 is None
        assert not target.exists()
    assert source.read_bytes() == b"original"
