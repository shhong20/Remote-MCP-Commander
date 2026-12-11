import base64
import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.binary_ops import read_binary_file
from remote_mcp_commander.agent.transfer_ops import FileTransferManager
from remote_mcp_commander.agent.windows_file_handles import (
    MAX_DOWNLOAD_SNAPSHOT_BYTES,
    read_verified_download_snapshot,
)


def test_native_snapshot_rejects_invalid_limit(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="limit"):
        read_verified_download_snapshot(
            str(tmp_path), tmp_path, max_file_bytes=MAX_DOWNLOAD_SNAPSHOT_BYTES + 1,
        )


@pytest.mark.skipif(os.name != "nt", reason="Windows verified binary read")
@pytest.mark.asyncio
async def test_binary_pages_preserve_exact_bytes(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "한글.bin"
    data = bytes(range(256)) * 2048
    target.write_bytes(data)
    opts = dict(roots=[root], max_file_bytes=1048576, windows_read_enabled=True)
    first = await read_binary_file("first", str(target), offset=0, max_bytes=262144, **opts)
    assert not first.rejected, first.error
    second = await read_binary_file(
        "second", str(target), offset=first.next_offset, max_bytes=262144, **opts,
    )
    assert second.eof and not second.rejected, second.error
    assert not first.eof
    assert base64.b64decode(first.data_base64) + base64.b64decode(second.data_base64) == data
    assert first.sha256 == second.sha256 == hashlib.sha256(data).hexdigest()
    denied = await read_binary_file(
        "deny", str(target), offset=0, max_bytes=16,
        **{**opts, "windows_read_enabled": False},
    )
    assert denied.rejected


@pytest.mark.skipif(os.name != "nt", reason="Windows verified download")
@pytest.mark.asyncio
async def test_download_snapshot_chunk_integrity_and_lifecycle(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "archive.zip"
    data = bytes(range(256)) * 8192
    target.write_bytes(data)
    manager = FileTransferManager(
        roots=[root], max_bytes=16 * 1048576, ttl_s=60, max_active=2,
        windows_read_enabled=True,
    )
    sid = "a" * 32
    try:
        started = await manager.start_download("start", sid, str(target))
        assert not started.rejected, started.error
        assert started.size == len(data) and started.sha256 == hashlib.sha256(data).hexdigest()
        target.write_bytes(b"changed")
        chunks = []
        offset = 0
        while offset < started.size:
            page = await manager.download_chunk("chunk", sid, offset=offset, max_bytes=262144)
            assert not page.rejected, page.error
            assert page.sha256 == started.sha256
            chunks.append(base64.b64decode(page.data_base64))
            assert page.next_offset > offset
            offset = page.next_offset
        assert b"".join(chunks) == data
        status = await manager.status("status", sid)
        assert status.kind == "download" and status.transferred == len(data)
        assert (await manager.close("close", sid)).closed
        assert (await manager.download_chunk("missing", sid, offset=0, max_bytes=1)).rejected
    finally:
        await manager.close_all()


@pytest.mark.skipif(os.name != "nt", reason="Windows verified download")
@pytest.mark.asyncio
async def test_download_denies_oversize_hardlink_and_upload(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside")
    alias = root / "alias.bin"
    os.link(outside, alias)
    large = root / "large.bin"
    with large.open("wb") as stream:
        stream.truncate(MAX_DOWNLOAD_SNAPSHOT_BYTES + 1)
    manager = FileTransferManager(
        roots=[root], max_bytes=16 * 1048576, ttl_s=60, max_active=2,
        windows_read_enabled=True,
    )
    try:
        for path in (outside, alias, large):
            assert (await manager.start_download("deny", "b" * 32, str(path))).rejected
        upload = await manager.start_upload(
            "upload", "c" * 32, str(root / "new.bin"), size=0,
            sha256=hashlib.sha256(b"").hexdigest(), overwrite=False, expected_sha256=None,
        )
        assert upload.rejected
        assert not (root / "new.bin").exists()
    finally:
        await manager.close_all()
