import asyncio
import os
import sys
from pathlib import Path

import psutil
import pytest

from remote_mcp_commander.agent.windows_job_async import _Capture, run_job_capture


def test_bounded_capture_keeps_prefix_and_marks_truncation() -> None:
    capture = _Capture(4)
    capture.append(b"abc")
    capture.append(b"def")
    capture.append(b"ghi")
    assert capture.data == b"abcd"
    assert capture.truncated


@pytest.mark.skipif(os.name == "nt", reason="non-Windows rejection")
@pytest.mark.asyncio
async def test_job_capture_unavailable_elsewhere() -> None:
    with pytest.raises(OSError, match="unavailable"):
        await run_job_capture(Path(sys.executable), [], timeout_s=1, max_output_bytes=1024)


@pytest.mark.skipif(os.name != "nt", reason="Windows native capture")
@pytest.mark.asyncio
async def test_job_capture_drains_large_output_with_bounded_retention() -> None:
    script = (
        "import sys;"
        "sys.stdout.buffer.write(b'x'*262144);"
        "sys.stderr.buffer.write(b'y'*262144);"
        "raise SystemExit(9)"
    )
    result = await run_job_capture(
        Path(sys.executable), ["-I", "-c", script], timeout_s=15, max_output_bytes=1024,
    )
    assert result.returncode == 9
    assert not result.timed_out
    assert result.stdout == b"x" * 1024
    assert result.stderr == b"y" * 1024
    assert result.stdout_truncated and result.stderr_truncated


@pytest.mark.skipif(os.name != "nt", reason="Windows native capture")
@pytest.mark.asyncio
async def test_job_capture_timeout_preserves_output() -> None:
    script = "import time; print('ready', flush=True); time.sleep(60)"
    result = await asyncio.wait_for(
        run_job_capture(
            Path(sys.executable), ["-I", "-c", script], timeout_s=3, max_output_bytes=1024,
        ),
        timeout=12,
    )
    assert result.timed_out
    assert result.stdout.strip() == b"ready"


@pytest.mark.skipif(os.name != "nt", reason="Windows native capture")
@pytest.mark.asyncio
async def test_job_capture_cancel_cleans_parent_and_descendant(tmp_path: Path) -> None:
    marker = tmp_path / "pids"
    script = (
        "import os, pathlib, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'])\n"
        "path = pathlib.Path(sys.argv[1])\n"
        "temp = path.with_suffix('.tmp')\n"
        "temp.write_text(f'{os.getpid()} {child.pid}', encoding='ascii')\n"
        "temp.replace(path)\n"
        "time.sleep(60)\n"
    )
    task = asyncio.create_task(run_job_capture(
        Path(sys.executable), ["-I", "-c", script, str(marker)],
        timeout_s=30, max_output_bytes=1024,
    ))
    processes = []
    try:
        async with asyncio.timeout(15):
            while not marker.exists():
                assert not task.done()
                await asyncio.sleep(0.05)
        processes = [
            psutil.Process(int(pid)) for pid in marker.read_text(encoding="ascii").split()
        ]
        assert all(process.is_running() for process in processes)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=5)
        for process in processes:
            await asyncio.to_thread(process.wait, 10)
            assert not process.is_running()
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
