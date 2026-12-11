import os
import struct
from pathlib import Path

import pytest

from remote_mcp_commander.agent.filesystem_ops import file_info, list_directory
from remote_mcp_commander.agent.windows_directory_handles import _directory_records


def test_directory_record_parser_rejects_invalid_offsets() -> None:
    header = struct.pack("<IIqqqqqqIII", 8, 0, 0, 0, 0, 0, 1, 1, 0, 2, 0)
    with pytest.raises(OSError, match="offset"):
        list(_directory_records(header + b"a\x00"))


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory metadata")
@pytest.mark.asyncio
async def test_native_directory_list_and_info(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "한글.txt"
    target.write_bytes(b"hello")
    (root / "subdir").mkdir()
    options = dict(roots=[root], windows_read_enabled=True)
    result = await list_directory("list", str(root), limit=50, **options)
    assert not result.rejected, result.error
    assert {entry.name for entry in result.entries} == {"한글.txt", "subdir"}
    info = await file_info("info", str(target), **options)
    assert not info.rejected, info.error
    assert info.kind == "file" and info.size == 5 and info.modified_at
    assert info.mode is None
    info = await file_info("root", str(root), **options)
    assert not info.rejected and info.kind == "directory", info.error
    limited = await list_directory("limit", str(root), limit=1, **options)
    assert not limited.rejected and limited.truncated and len(limited.entries) == 1
    denied = await list_directory("deny", str(tmp_path), limit=50, **options)
    assert denied.rejected
    denied = await file_info("disabled", str(target), roots=[root])
    assert denied.rejected


@pytest.mark.skipif(os.name != "nt", reason="Windows native directory metadata")
@pytest.mark.asyncio
async def test_native_directory_does_not_follow_reparse_points(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = tmp_path / "outside"
    target.mkdir()
    alias = root / "alias"
    try:
        alias.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Windows symlink creation unavailable: {exc}")
    options = dict(roots=[root], windows_read_enabled=True)
    result = await list_directory("list", str(root), limit=50, **options)
    assert not result.rejected, result.error
    assert not result.entries
    assert (await file_info("info", str(alias), **options)).rejected
