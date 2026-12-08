import base64
import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.transfer_ops import FileTransferManager
from remote_mcp_commander.agent.windows_stream_download import WindowsStreamDownload

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows live download handles")


@pytest.mark.asyncio
async def test_large_download_streams_and_releases_handles(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "large.bin"
    data = bytes(range(256)) * (17 * 4096)
    target.write_bytes(data)
    manager = FileTransferManager(
        roots=[root], max_bytes=32 * 1048576, ttl_s=60, max_active=2,
        windows_read_enabled=True,
    )
    sid = "a" * 32
    try:
        start = await manager.start_download("start", sid, str(target))
        assert not start.rejected, start.error
        assert start.size == len(data) and start.sha256 == hashlib.sha256(data).hexdigest()
        session = manager._sessions[sid]
        assert isinstance(session.stream, WindowsStreamDownload)
        assert not session.data
        with pytest.raises(OSError):
            target.write_bytes(b"changed")
        for offset in (0, 262143, len(data) - 16, len(data)):
            result = await manager.download_chunk("chunk", sid, offset=offset, max_bytes=32)
            assert not result.rejected, result.error
            assert base64.b64decode(result.data_base64) == data[offset:offset + 32]
            assert result.sha256 == start.sha256
        assert (await manager.close("close", sid)).closed
        target.write_bytes(b"released")
    finally:
        await manager.close_all()


@pytest.mark.asyncio
async def test_stream_integrity_failure_invalidates_session(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "large.bin"
    with target.open("wb") as stream:
        stream.truncate(17 * 1048576)
    manager = FileTransferManager(
        roots=[root], max_bytes=32 * 1048576, ttl_s=60, max_active=2,
        windows_read_enabled=True,
    )
    sid = "b" * 32
    try:
        start = await manager.start_download("start", sid, str(target))
        assert not start.rejected, start.error
        native = manager._sessions[sid].stream
        assert native is not None
        native._hashes = (b"invalid", *native._hashes[1:])
        result = await manager.download_chunk("chunk", sid, offset=0, max_bytes=32)
        assert result.rejected and not result.data_base64
        assert native.closed
        assert (await manager.status("status", sid)).rejected
        target.unlink()
    finally:
        await manager.close_all()
