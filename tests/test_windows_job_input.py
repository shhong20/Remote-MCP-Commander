import asyncio
import os
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.agent.windows_job_async import NativeJobSession

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native stdin")


@pytest.mark.asyncio
async def test_interactive_input_round_trip_and_eof() -> None:
    script = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"
    session = NativeJobSession(Path(sys.executable), ["-I", "-c", script], interactive=True)
    capture = asyncio.create_task(session.capture(timeout_s=15, max_output_bytes=32768))
    try:
        payload = bytes(range(256)) * 64
        result = await session.write_input(payload, timeout_s=5)
        assert result.accepted_bytes == len(payload)
        assert not result.timed_out and not result.closed
        session.close_input()
        output = await asyncio.wait_for(capture, 15)
        assert output.stdout == payload
        assert output.returncode == 0
        assert (await session.write_input(b"late", timeout_s=1)).closed
    finally:
        if not capture.done():
            capture.cancel()
            await asyncio.gather(capture, return_exceptions=True)
        session.close()


@pytest.mark.asyncio
async def test_input_backpressure_is_bounded_without_blocking_event_loop() -> None:
    session = NativeJobSession(
        Path(sys.executable), ["-I", "-c", "import time; time.sleep(60)"], interactive=True,
    )
    try:
        async def fill():
            for _ in range(64):
                result = await session.write_input(b"x" * 16384, timeout_s=0.1)
                if result.timed_out:
                    return result
            pytest.fail("pipe did not reach backpressure")

        async def heartbeat():
            await asyncio.sleep(0.05)
            return True

        result, alive = await asyncio.wait_for(
            asyncio.gather(fill(), heartbeat()), timeout=10,
        )
        assert alive and result.timed_out
        assert 0 <= result.accepted_bytes < 16384
        assert not result.closed
        with pytest.raises(ValueError, match="bounds"):
            await session.write_input(b"x" * 16385, timeout_s=1)
    finally:
        session.close()


@pytest.mark.asyncio
async def test_default_job_session_still_rejects_input() -> None:
    session = NativeJobSession(Path(sys.executable), ["-I", "-c", "print('ready')"])
    try:
        denied = await session.write_input(b"ignored", timeout_s=1)
        assert denied.closed and denied.accepted_bytes == 0
        result = await session.capture(timeout_s=5, max_output_bytes=1024)
        assert result.returncode == 0 and result.stdout.strip() == b"ready"
    finally:
        session.close()
