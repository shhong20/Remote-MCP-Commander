import asyncio
import os
import sys
from pathlib import Path
from unittest.mock import AsyncMock

import psutil
import pytest

from remote_mcp_commander.agent import session_ops
from remote_mcp_commander.agent.capabilities import detect_capabilities
from remote_mcp_commander.agent.session_ops import CommandSessionManager
from remote_mcp_commander.config import Settings

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native session integration")


def manager() -> CommandSessionManager:
    return CommandSessionManager(
        allowlist={"hostname", "whoami"}, timeout_s=10, max_output_bytes=1024,
    )


@pytest.mark.asyncio
async def test_native_sessions_use_jobs_and_preserve_output_contract(monkeypatch) -> None:
    fallback = AsyncMock(side_effect=AssertionError("uncontained subprocess fallback"))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fallback)
    sessions = manager()
    sid = "c" * 32
    try:
        started = await sessions.start("start", sid, ["hostname"])
        assert not started.rejected, started.error
        assert started.pid
        assert started.lifecycle_phase == "running" and started.input_state == "disabled"
        denied = await sessions.write_input("input", sid, "ignored")
        assert denied.rejected
        denied_signal = await sessions.signal_session("signal", sid, "term")
        assert denied_signal.rejected
        async with asyncio.timeout(15):
            while (status := await sessions.status("status", sid)).state == "running":
                await asyncio.sleep(0.05)
        assert status.state == "completed" and status.returncode == 0, status.error
        assert status.lifecycle_phase == "finished" and status.input_state == "closed"
        assert status.stdout.strip()
        output = await sessions.output(
            "out", sid, stdout_offset=0, stderr_offset=0, max_chars=1024,
        )
        assert output.stdout == status.stdout
        assert (await sessions.close_stdin("close", sid)).closed
        fallback.assert_not_awaited()
    finally:
        await sessions.cancel_all()


@pytest.mark.asyncio
async def test_native_session_disconnect_cancels_owned_process(monkeypatch, tmp_path: Path):
    marker = tmp_path / "pid"
    script = (
        "import os,pathlib,sys,time;"
        "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()),encoding='ascii');"
        "print('ready',flush=True);time.sleep(60)"
    )
    # Local test-only subclass. Remote profiles are not expanded.
    original = session_ops.NativeJobSession

    class TestJob(original):
        def __init__(self, executable, args):
            super().__init__(Path(sys.executable), ["-I", "-c", script, str(marker)])

    monkeypatch.setattr(session_ops, "NativeJobSession", TestJob)
    sessions = manager()
    sid = "d" * 32
    try:
        started = await sessions.start("start", sid, ["hostname"])
        assert not started.rejected, started.error
        process = psutil.Process(started.pid)
        async with asyncio.timeout(15):
            while "ready" not in (await sessions.status("status", sid)).stdout:
                await asyncio.sleep(0.05)
        await asyncio.wait_for(sessions.cancel_all(), 10)
        status = await sessions.status("status", sid)
        assert status.state == "cancelled", status.error
        await asyncio.to_thread(process.wait, 10)
        assert not process.is_running()
        assert status.stdout.strip() == "ready"
    finally:
        await sessions.cancel_all()


def test_native_capabilities_do_not_advertise_unsupported_input_or_signals() -> None:
    settings = Settings(_env_file=None, operation_mode="personal")
    capabilities = detect_capabilities(settings, [])
    assert "command.session" in capabilities
    assert "command.stdin" not in capabilities
    assert "command.session_signal" not in capabilities
