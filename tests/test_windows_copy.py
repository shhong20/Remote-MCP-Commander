import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_copy
from remote_mcp_commander.agent.windows_copy import (
    _validate_copy_paths,
    copy_verified_windows_file,
)


def test_copy_contract_rejects_aliases_and_internal_names() -> None:
    digest = "a" * 64
    source = r"C:\workspace\source.txt"
    for destination in (
        r"C:\workspace\SOURCE.txt",
        r"C:\workspace\.remote-mcp-recovery-test.backup",
        r"C:\workspace\..\outside.txt",
        r"\\server\share\copy.txt",
        r"C:\workspace\copy.txt:extra",
    ):
        with pytest.raises((ValueError, PermissionError)):
            _validate_copy_paths(source, destination, digest)
    with pytest.raises(ValueError, match="SHA-256"):
        _validate_copy_paths(source, r"C:\workspace\copy.txt", "invalid")


@pytest.mark.skipif(os.name != "nt", reason="Windows verified native copy")
@pytest.mark.parametrize("data", [b"", b"\x00\xff" * 150000], ids=["empty", "binary-300k"])
def test_copy_preserves_source_and_verifies_content(tmp_path: Path, data: bytes) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "원본.bin"
    target = root / "복사.bin"
    source.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    result = copy_verified_windows_file(
        str(source), str(target), root, expected_sha256=digest,
    )
    assert result.size == len(data) and result.sha256 == digest
    assert source.read_bytes() == target.read_bytes() == data
    assert source.stat().st_ino != target.stat().st_ino
    assert not list(root.glob(".remote-mcp-stage-*"))


@pytest.mark.skipif(os.name != "nt", reason="Windows verified native copy")
def test_copy_rejects_stale_hash_existing_target_and_outside_root(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    target = root / "target.txt"
    source.write_bytes(b"original")
    digest = hashlib.sha256(b"original").hexdigest()
    with pytest.raises(ValueError, match="SHA-256"):
        copy_verified_windows_file(str(source), str(target), root, expected_sha256="0" * 64)
    assert not target.exists()
    target.write_bytes(b"existing")
    with pytest.raises(OSError):
        copy_verified_windows_file(str(source), str(target), root, expected_sha256=digest)
    outside = tmp_path / "outside.txt"
    with pytest.raises(PermissionError):
        copy_verified_windows_file(str(source), str(outside), root, expected_sha256=digest)
    assert target.read_bytes() == b"existing"
    assert source.read_bytes() == b"original" and not outside.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows verified native copy")
def test_copy_refuses_acl_mismatch_before_data_write(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    source.write_bytes(b"secret")
    target = root / "target.txt"

    def deny(*args):
        raise PermissionError("security mismatch")

    monkeypatch.setattr(windows_copy, "require_matching_security", deny)
    with pytest.raises(PermissionError, match="security"):
        copy_verified_windows_file(
            str(source), str(target), root, expected_sha256=hashlib.sha256(b"secret").hexdigest(),
        )
    assert list(root.iterdir()) == [source]


@pytest.mark.skipif(os.name != "nt", reason="Windows verified native copy")
def test_copy_refuses_late_destination(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    source = root / "source.txt"
    target = root / "target.txt"
    source.write_bytes(b"original")
    real = windows_copy.WindowsNewFileUpload

    class LateTarget(real):
        def finish(self):
            target.write_bytes(b"late arrival")
            return super().finish()

    monkeypatch.setattr(windows_copy, "WindowsNewFileUpload", LateTarget)
    with pytest.raises(OSError):
        copy_verified_windows_file(
            str(source), str(target), root, expected_sha256=hashlib.sha256(b"original").hexdigest(),
        )
    assert target.read_bytes() == b"late arrival"
    assert source.read_bytes() == b"original"
    assert not list(root.glob(".remote-mcp-stage-*"))
