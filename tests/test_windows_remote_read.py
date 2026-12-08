import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.capabilities import detect_capabilities
from remote_mcp_commander.agent.file_ops import read_many_text_files, read_text_file
from remote_mcp_commander.config import Settings

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows verified remote read")


@pytest.mark.asyncio
async def test_verified_remote_read_contract(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "한글.txt"
    data = "abc한글xyz".encode()
    target.write_bytes(data)
    kwargs = dict(roots=[root], max_file_bytes=1024, windows_read_enabled=True)
    first = await read_text_file("first", str(target), offset=0, max_bytes=4, **kwargs)
    assert not first.rejected, first.error
    assert first.content == "abc" and first.next_offset == 3
    second = await read_text_file(
        "second", str(target), offset=first.next_offset, max_bytes=32, **kwargs,
    )
    assert second.content == "한글xyz" and second.eof
    assert first.sha256 == second.sha256 == hashlib.sha256(data).hexdigest()
    assert first.size == len(data)
    end = await read_text_file("end", str(target), offset=len(data), max_bytes=4, **kwargs)
    assert end.eof and end.content == "" and not end.rejected
    denied = await read_text_file(
        "disabled", str(target), roots=[root], offset=0, max_bytes=4, max_file_bytes=1024,
    )
    assert denied.rejected


@pytest.mark.asyncio
async def test_verified_multi_read_rejects_hardlinks_and_oversize(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    valid = root / "valid.txt"
    valid.write_text("hello", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    alias = root / "alias.txt"
    os.link(outside, alias)
    large = root / "large.txt"
    large.write_bytes(b"x" * 1025)
    result = await read_many_text_files(
        "many", [str(valid), str(alias), str(outside), str(large)],
        roots=[root], max_bytes_per_file=128, max_total_bytes=1024,
        max_file_bytes=1024, windows_read_enabled=True,
    )
    assert len(result.files) == 4
    assert result.files[0].content == "hello"
    assert all(item.rejected and not item.content for item in result.files[1:])


def test_windows_filesystem_capabilities_are_explicit(tmp_path: Path) -> None:
    disabled = Settings(_env_file=None, operation_mode="personal")
    enabled = Settings(
        _env_file=None, operation_mode="personal", windows_verified_read_enabled=True,
    )
    assert "file.read" not in detect_capabilities(disabled, [tmp_path])
    caps = detect_capabilities(enabled, [tmp_path])
    assert {
        "file.read", "file.read_many", "filesystem.search", "filesystem.search_session",
        "file.binary_read", "file.transfer_download",
    } <= set(caps)
    assert not {
        "file.write", "filesystem.mutate", "file.binary_write",
        "file.transfer_upload", "file.edit",
    }.intersection(caps)
