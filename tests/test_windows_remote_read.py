import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.capabilities import detect_capabilities
from remote_mcp_commander.agent.file_ops import (
    read_many_text_files,
    read_text_file,
    read_text_lines,
    tail_text_file,
)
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
        "file.read", "file.read_lines", "file.tail", "file.read_many",
        "filesystem.search", "filesystem.search_session",
        "file.binary_read", "file.transfer_download",
    } <= set(caps)
    assert not {
        "file.write", "filesystem.mutate", "file.binary_write",
        "file.transfer_upload", "file.edit",
    }.intersection(caps)

@pytest.mark.asyncio
async def test_verified_windows_line_ranges_and_tail(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "한글.log"
    data = "첫째\r\n둘째\r\n셋째".encode()
    target.write_bytes(data)
    kwargs = dict(roots=[root], max_file_bytes=1024, windows_read_enabled=True)
    middle = await read_text_lines("middle", str(target), offset=1, max_lines=1, **kwargs)
    assert not middle.rejected, middle.error
    assert middle.content == "둘째\r\n"
    assert (middle.total_lines, middle.start_line, middle.next_line, middle.eof) == (
        3, 1, 2, False,
    )
    assert middle.sha256 == hashlib.sha256(data).hexdigest()
    last = await read_text_lines("last", str(target), offset=-2, max_lines=1, **kwargs)
    assert last.content == "둘째\r\n셋째"
    assert last.eof
    beyond = await read_text_lines("end", str(target), offset=20, max_lines=1, **kwargs)
    assert beyond.eof and beyond.content == "" and not beyond.rejected
    tail = await tail_text_file(
        "tail", str(target), roots=[root], lines=2, max_bytes=4096,
        windows_read_enabled=True,
    )
    assert not tail.rejected, tail.error
    assert tail.content == last.content and tail.lines_returned == 2
    assert tail.size == len(data) and tail.scanned_bytes == len(data)


@pytest.mark.asyncio
async def test_verified_windows_tail_is_bounded_on_large_files(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "large.log"
    line = ("가" * 100 + "\r\n").encode()
    target.write_bytes(line * 5000)
    kwargs = dict(roots=[root], windows_read_enabled=True)
    assert target.stat().st_size > 1048576
    result = await tail_text_file("tail", str(target), lines=3, max_bytes=4096, **kwargs)
    assert not result.rejected, result.error
    assert result.content == line.decode() * 3
    assert result.lines_returned == 3 and not result.truncated
    assert result.scanned_bytes == 4096
    rejected = await read_text_lines(
        "lines", str(target), offset=0, max_lines=1, max_file_bytes=1048576, **kwargs,
    )
    assert rejected.rejected and not rejected.content
    target.write_bytes(b"header\n" + b"x" * 5000)
    partial = await tail_text_file("partial", str(target), lines=1, max_bytes=4096, **kwargs)
    assert not partial.rejected and partial.truncated and partial.content == ""
    assert partial.lines_returned == 0 and partial.scanned_bytes == 4096
    target.write_bytes(b"")
    empty = await tail_text_file("empty", str(target), lines=1, max_bytes=4096, **kwargs)
    assert not empty.rejected and empty.size == empty.scanned_bytes == empty.lines_returned == 0


@pytest.mark.asyncio
async def test_verified_windows_line_tail_denials(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"secret\n")
    alias = root / "alias.txt"
    os.link(outside, alias)
    binary = root / "binary.txt"
    binary.write_bytes(b"ok\n\x00bad\n")
    invalid = root / "invalid.txt"
    invalid.write_bytes(b"ok\n\xffbad")
    valid = root / "valid.txt"
    valid.write_bytes(b"ok\n")
    for target, enabled in [
        (outside, True), (alias, True), (binary, True),
        (invalid, True), (root, True), (valid, False),
    ]:
        kwargs = dict(roots=[root], windows_read_enabled=enabled)
        line_result = await read_text_lines(
            "line", str(target), offset=0, max_lines=1, max_file_bytes=1024, **kwargs,
        )
        tail_result = await tail_text_file(
            "tail", str(target), lines=1, max_bytes=4096, **kwargs,
        )
        assert line_result.rejected and not line_result.content
        assert tail_result.rejected and not tail_result.content
