import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.windows_new_upload import (
    MAX_UPLOAD_BYTES,
    WindowsNewFileUpload,
)


def test_upload_rejects_invalid_size_before_native_access(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="size"):
        WindowsNewFileUpload(
            str(tmp_path / "new.bin"), tmp_path,
            size=MAX_UPLOAD_BYTES + 1, sha256="0" * 64,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows native create-only upload")
def test_new_upload_chunks_and_commit(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    parent = root / "child"
    parent.mkdir()
    target = parent / "한글.bin"
    data = bytes(range(256)) * 2048
    digest = hashlib.sha256(data).hexdigest()
    with WindowsNewFileUpload(str(target), root, size=len(data), sha256=digest) as upload:
        assert not target.exists()
        assert upload.write(0, data[:262144]) == 262144
        assert upload.write(0, data[:262144]) == 262144
        with pytest.raises(ValueError, match="differs"):
            upload.write(0, b"wrong")
        with pytest.raises(ValueError, match="offset"):
            upload.write(262145, b"x")
        assert not target.exists()
        assert upload.write(262144, data[262144:]) == len(data)
        assert upload.finish() == digest
    assert target.read_bytes() == data
    assert not list(parent.glob(".remote-mcp-stage-*"))


@pytest.mark.skipif(os.name != "nt", reason="Windows native create-only upload")
def test_upload_never_overwrites_existing_or_late_target(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "existing.bin"
    target.write_bytes(b"original")
    digest = hashlib.sha256(b"new").hexdigest()
    with pytest.raises(FileExistsError):
        WindowsNewFileUpload(str(target), root, size=3, sha256=digest)
    assert target.read_bytes() == b"original"
    late = root / "late.bin"
    with WindowsNewFileUpload(str(late), root, size=3, sha256=digest) as upload:
        upload.write(0, b"new")
        late.write_bytes(b"appeared")
        with pytest.raises(OSError):
            upload.finish()
    assert late.read_bytes() == b"appeared"
    assert not list(root.glob(".remote-mcp-stage-*"))


@pytest.mark.skipif(os.name != "nt", reason="Windows native create-only upload")
def test_upload_hash_failure_and_abort_cleanup(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "new.bin"
    with WindowsNewFileUpload(str(target), root, size=3, sha256="0" * 64) as upload:
        upload.write(0, b"bad")
        with pytest.raises(ValueError, match="SHA-256"):
            upload.finish()
    assert not target.exists()
    assert not list(root.glob(".remote-mcp-stage-*"))
    with WindowsNewFileUpload(str(target), root, size=5, sha256="0" * 64) as upload:
        upload.write(0, b"a")
        with pytest.raises(ValueError, match="incomplete"):
            upload.finish()
    assert not target.exists()
    assert not list(root.glob(".remote-mcp-stage-*"))


@pytest.mark.skipif(os.name != "nt", reason="Windows native create-only upload")
def test_upload_rejects_outside_and_reparse_parent(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(PermissionError):
        WindowsNewFileUpload(str(outside / "new.bin"), root, size=0, sha256="0" * 64)
    alias = root / "alias"
    try:
        alias.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Windows symlink creation unavailable: {exc}")
    with pytest.raises(PermissionError):
        WindowsNewFileUpload(str(alias / "new.bin"), root, size=0, sha256="0" * 64)
    assert not list(outside.iterdir())
