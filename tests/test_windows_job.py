import os
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

from remote_mcp_commander.agent.windows_job import WindowsJob


@pytest.mark.skipif(os.name == "nt", reason="non-Windows rejection")
def test_windows_job_unavailable_elsewhere() -> None:
    with pytest.raises(OSError, match="unavailable"):
        WindowsJob()


@pytest.mark.skipif(os.name != "nt", reason="Windows native Job Object")
def test_job_close_is_idempotent() -> None:
    with WindowsJob() as job:
        assert job.handle
    job.close()
    with pytest.raises(RuntimeError, match="closed"):
        _ = job.handle


@pytest.mark.skipif(os.name != "nt", reason="Windows native Job Object")
def test_job_closes_owned_parent_and_descendant(tmp_path: Path) -> None:
    marker = tmp_path / "child-pid"
    script = (
        "import pathlib, subprocess, sys, time\n"
        "if sys.stdin.read(1) != '1': sys.exit(2)\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "pathlib.Path(sys.argv[1]).write_text(str(child.pid), encoding='ascii')\n"
        "time.sleep(60)\n"
    )
    # The fixture cannot spawn its descendant before the job assignment succeeds.
    parent = subprocess.Popen(
        [sys.executable, "-I", "-c", script, str(marker)],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    child = None
    try:
        with WindowsJob() as job:
            # Popen owns this native handle; the test does not close or duplicate it.
            job.assign_created_process_handle(int(parent._handle))
            assert parent.stdin is not None
            parent.stdin.write(b"1")
            parent.stdin.flush()
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if marker.exists():
                    value = marker.read_text(encoding="ascii")
                    if value.isdigit():
                        child = psutil.Process(int(value))
                        break
                assert parent.poll() is None
                time.sleep(0.05)
            assert child is not None, "fixture failed to start its descendant"
            assert child.is_running()
        parent.wait(timeout=10)
        child.wait(timeout=10)
        assert parent.poll() is not None
        assert not child.is_running()
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=10)
        if parent.stdin is not None:
            parent.stdin.close()
        if child is not None and child.is_running():
            child.kill()
            child.wait(timeout=10)
