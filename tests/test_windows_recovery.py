import hashlib
import os
import struct
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_recovery
from remote_mcp_commander.agent.windows_recovery import (
    create_verified_recovery_copy,
    inspect_original,
    inspect_recovery_copy,
)
from remote_mcp_commander.agent.windows_security_metadata import parse_stream_names


def test_stream_parser_accepts_default_and_rejects_invalid_length() -> None:
    name = "::$DATA".encode("utf-16-le")
    record = struct.pack("<IIqq", 0, len(name), 0, 0) + name
    assert parse_stream_names(record) == ("::$DATA",)
    with pytest.raises(ValueError, match="record"):
        parse_stream_names(struct.pack("<IIqq", 0, 999, 0, 0) + name)


@pytest.mark.skipif(os.name != "nt", reason="Windows recovery copy")
def test_recovery_copy_integrity_and_original_change(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "한글.txt"
    original.write_bytes(b"original")
    digest = hashlib.sha256(b"original").hexdigest()
    copy = create_verified_recovery_copy(str(original), root, expected_sha256=digest)
    assert Path(copy.backup_path).read_bytes() == b"original"
    assert inspect_recovery_copy(copy, root) == "verified"
    assert inspect_original(copy, root) == "unchanged"
    original.write_bytes(b"changed")
    assert inspect_original(copy, root) == "changed"
    assert inspect_recovery_copy(copy, root) == "verified"
    Path(copy.backup_path).write_bytes(b"corrupt!")
    assert inspect_recovery_copy(copy, root) == "changed"
    assert original.read_bytes() == b"changed"


@pytest.mark.skipif(os.name != "nt", reason="Windows recovery copy")
def test_recovery_rejects_acl_mismatch_before_copy(monkeypatch, tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "original.txt"
    original.write_bytes(b"secret")

    def deny(*args):
        raise PermissionError("staging owner/group/DACL differs from original")

    monkeypatch.setattr(windows_recovery, "require_matching_security", deny)
    with pytest.raises(PermissionError, match="DACL"):
        create_verified_recovery_copy(
            str(original), root, expected_sha256=hashlib.sha256(b"secret").hexdigest(),
        )
    assert list(root.iterdir()) == [original]


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS named streams")
def test_recovery_rejects_additional_data_stream(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    original = root / "original.txt"
    original.write_bytes(b"original")
    try:
        Path(str(original) + ":extra").write_bytes(b"metadata")
    except OSError as exc:
        pytest.skip(f"named streams unavailable: {exc}")
    with pytest.raises(PermissionError, match="additional streams"):
        create_verified_recovery_copy(
            str(original), root, expected_sha256=hashlib.sha256(b"original").hexdigest(),
        )
    assert list(root.iterdir()) == [original]
