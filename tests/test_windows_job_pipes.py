import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from remote_mcp_commander.agent.windows_job import WindowsJob
from remote_mcp_commander.agent.windows_job_pipes import create_in_job_with_pipes

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native pipes")


def test_binary_stdin_stdout_and_stderr() -> None:
    script = (
        "import sys;"
        "data=sys.stdin.buffer.read();"
        "sys.stdout.buffer.write(data);"
        "sys.stderr.buffer.write(b'error-channel');"
        "raise SystemExit(9)"
    )
    with WindowsJob() as job:
        with create_in_job_with_pipes(job, Path(sys.executable), ["-I", "-c", script]) as pipes:
            payload = bytes(range(256))
            assert pipes.stdin.write(payload) == len(payload)
            pipes.stdin.close()
            assert pipes.process.wait(15000) == 9
            assert pipes.stdout.read() == payload
            assert pipes.stderr.read() == b"error-channel"


def test_concurrent_output_drain_and_eof() -> None:
    script = (
        "import sys;"
        "sys.stdout.buffer.write(b'x'*262144);"
        "sys.stderr.buffer.write(b'y'*262144)"
    )
    with WindowsJob() as job:
        with create_in_job_with_pipes(job, Path(sys.executable), ["-I", "-c", script]) as pipes:
            pipes.stdin.close()
            with ThreadPoolExecutor(max_workers=2) as pool:
                stdout = pool.submit(pipes.stdout.read)
                stderr = pool.submit(pipes.stderr.read)
                try:
                    assert pipes.process.wait(15000) == 0
                    assert stdout.result(timeout=5) == b"x" * 262144
                    assert stderr.result(timeout=5) == b"y" * 262144
                finally:
                    job.close()


def test_job_close_unblocks_active_pipe_read() -> None:
    script = "import time; time.sleep(60)"
    with WindowsJob() as job:
        with create_in_job_with_pipes(job, Path(sys.executable), ["-I", "-c", script]) as pipes:
            pipes.stdin.close()
            with ThreadPoolExecutor(max_workers=1) as pool:
                output = pool.submit(pipes.stdout.read)
                try:
                    assert pipes.process.wait(0) is None
                    job.close()
                    assert pipes.process.wait(10000) is not None
                    assert output.result(timeout=5) == b""
                finally:
                    job.close()


def test_failed_launch_closes_pipe_resources(tmp_path: Path, monkeypatch) -> None:
    from remote_mcp_commander.agent import windows_job_pipes

    opened: list[int] = []
    original = os.pipe

    def tracked_pipe() -> tuple[int, int]:
        pair = original()
        opened.extend(pair)
        return pair

    monkeypatch.setattr(windows_job_pipes.os, "pipe", tracked_pipe)
    invalid = tmp_path / "invalid.exe"
    invalid.write_bytes(b"invalid")
    with WindowsJob() as job:
        with pytest.raises(OSError):
            create_in_job_with_pipes(job, invalid, [])
    assert len(opened) == 6
    for fd in opened:
        with pytest.raises(OSError):
            os.fstat(fd)
