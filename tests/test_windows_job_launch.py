import os
import sys
import time
from pathlib import Path

import psutil
import pytest

from remote_mcp_commander.agent.windows_job import WindowsJob
from remote_mcp_commander.agent.windows_job_launch import create_in_job

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native process creation")


def test_creation_time_job_normal_exit() -> None:
    with WindowsJob() as job:
        with create_in_job(job, Path(sys.executable), ["-I", "-c", "raise SystemExit(7)"]) as proc:
            assert proc.wait(15000) == 7
        proc.close()
        with pytest.raises(RuntimeError, match="closed"):
            _ = proc.handle


def test_creation_time_job_owns_ungated_descendant(tmp_path: Path) -> None:
    marker = tmp_path / "child-pid"
    script = (
        "import pathlib, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'])\n"
        "path = pathlib.Path(sys.argv[1])\n"
        "temp = path.with_suffix('.tmp')\n"
        "temp.write_text(str(child.pid), encoding='ascii')\n"
        "temp.replace(path)\n"
        "time.sleep(60)\n"
    )
    with WindowsJob() as job:
        with create_in_job(job, Path(sys.executable), ["-I", "-c", script, str(marker)]) as proc:
            assert proc.in_job(job)
            deadline = time.monotonic() + 15
            while not marker.exists() and time.monotonic() < deadline:
                assert proc.wait(0) is None
                time.sleep(0.05)
            assert marker.exists(), "descendant was not created"
            child = psutil.Process(int(marker.read_text(encoding="ascii")))
            assert child.is_running()
            job.close()
            assert proc.wait(10000) is not None
            child.wait(timeout=10)
            assert not child.is_running()


def test_creation_time_job_rejects_invalid_or_closed_inputs(tmp_path: Path) -> None:
    with WindowsJob() as job:
        with pytest.raises(ValueError, match="absolute"):
            create_in_job(job, Path("relative.exe"), [])
        fake = tmp_path / "fake.exe"
        fake.write_bytes(b"not a PE executable")
        with pytest.raises(OSError):
            create_in_job(job, fake, [])
        with pytest.raises(ValueError, match="NUL"):
            create_in_job(job, Path(sys.executable), ["bad\x00arg"])
    with pytest.raises(RuntimeError, match="closed"):
        create_in_job(job, Path(sys.executable), [])
