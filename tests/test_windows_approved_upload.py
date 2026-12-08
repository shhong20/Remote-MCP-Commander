import base64
import hashlib
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.capabilities import detect_capabilities
from remote_mcp_commander.agent.transfer_ops import FileTransferManager
from remote_mcp_commander.config import Settings

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows approved upload")


@pytest.mark.asyncio
async def test_approved_upload_manager_lifecycle(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    path = root / "new.bin"
    manager = FileTransferManager(
        roots=[root], max_bytes=1048576, ttl_s=60, max_active=2,
        windows_read_enabled=True, windows_upload_enabled=True,
    )
    data = b"abc"
    opts = dict(
        size=len(data), sha256=hashlib.sha256(data).hexdigest(),
        overwrite=False, expected_sha256=None,
    )
    sid = "a" * 32
    try:
        assert (await manager.start_upload("denied", sid, str(path), **opts)).rejected
        started = await manager.start_upload(
            "start", sid, str(path), approved_create=True, **opts,
        )
        assert not started.rejected, started.error
        assert not path.exists()
        chunk = await manager.upload_chunk(
            "chunk", sid, offset=0, data_base64=base64.b64encode(data).decode("ascii"),
        )
        assert chunk.complete and not chunk.rejected, chunk.error
        status = await manager.status("status", sid)
        assert status.kind == "upload" and status.transferred == len(data)
        finished = await manager.finish_upload("finish", sid)
        assert finished.committed and not finished.rejected, finished.error
        assert path.read_bytes() == data
        assert (await manager.finish_upload("repeat", sid)).rejected
        other = root / "aborted.bin"
        assert not (await manager.start_upload(
            "abort", "b" * 32, str(other), approved_create=True, **opts,
        )).rejected
        assert (await manager.close("close", "b" * 32)).closed
        assert not other.exists()
        assert not list(root.glob(".remote-mcp-stage-*"))
    finally:
        await manager.close_all()


def test_windows_upload_capability_is_explicit_and_distinct(tmp_path: Path) -> None:
    capability = "file.transfer_upload_approved_create"
    disabled = Settings(
        _env_file=None, operation_mode="personal", windows_verified_read_enabled=True,
    )
    enabled = Settings(
        _env_file=None, operation_mode="personal", windows_verified_read_enabled=True,
        windows_approved_upload_enabled=True,
    )
    assert capability not in detect_capabilities(disabled, [tmp_path])
    caps = detect_capabilities(enabled, [tmp_path])
    assert capability in caps and "file.transfer_upload" not in caps
