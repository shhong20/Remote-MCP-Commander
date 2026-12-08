import os
import subprocess
import sys

import pytest

from remote_mcp_commander.agent.windows_conpty import _size, open_local_conpty


def test_conpty_dimensions_and_non_windows_refusal() -> None:
    assert (_size(80, 24).X, _size(80, 24).Y) == (80, 24)
    for columns, rows in [(0, 24), (80, 0), (501, 24), (80, 501)]:
        with pytest.raises(ValueError):
            _size(columns, rows)
    if os.name != "nt":
        from pathlib import Path

        with pytest.raises(OSError, match="unavailable"):
            with open_local_conpty(Path(sys.executable), []):
                pass


_NATIVE = """
import sys
from pathlib import Path
from remote_mcp_commander.agent.windows_conpty import open_local_conpty

mode = sys.argv[1]
if mode == "output":
    script = "import time; time.sleep(1); print('CONPTY_OK', flush=True)"
    with open_local_conpty(Path(sys.executable), ["-I", "-c", script]) as console:
        assert console.in_job()
        console.resize(100, 30)
        assert console.wait(15000) == 0
    output, truncated = console.output()
    assert b"CONPTY_OK" in output, repr(output)
    assert not truncated
elif mode == "bounded":
    script = "print('x' * 100000, flush=True)"
    with open_local_conpty(
        Path(sys.executable), ["-I", "-c", script], max_output_bytes=128,
    ) as console:
        assert console.wait(15000) == 0
    output, truncated = console.output()
    assert len(output) == 128 and truncated
elif mode == "cancel":
    import psutil
    script = "import time; time.sleep(60)"
    with open_local_conpty(Path(sys.executable), ["-I", "-c", script]) as console:
        proc = psutil.Process(console.pid)
        assert console.in_job() and console.wait(0) is None
    try:
        proc.wait(timeout=10)
    except psutil.NoSuchProcess:
        pass
    assert not proc.is_running()
elif mode == "failed_start":
    try:
        with open_local_conpty(Path("relative.exe"), []):
            raise AssertionError("unexpected process")
    except ValueError as exc:
        assert "absolute" in str(exc)
"""


@pytest.mark.skipif(os.name != "nt", reason="native Windows pseudoconsole")
@pytest.mark.parametrize("mode", ["output", "bounded", "cancel", "failed_start"])
def test_native_conpty_lifecycle(mode: str) -> None:
    # A hard parent deadline bounds regressions in synchronous console teardown.
    result = subprocess.run(
        [sys.executable, "-c", _NATIVE, mode],
        capture_output=True, timeout=45, close_fds=True, check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
