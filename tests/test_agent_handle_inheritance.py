"""Keep native Job pipe handles isolated from other Agent launch paths."""
import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_job_pipes
from remote_mcp_commander.agent.windows_job import WindowsJob


def test_agent_subprocess_launches_explicitly_close_unlisted_fds() -> None:
    root = Path(windows_job_pipes.__file__).parent
    checked = []
    failures = []
    launchers = {
        "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell",
        "subprocess.run", "subprocess.Popen", "subprocess.call",
        "subprocess.check_call", "subprocess.check_output",
    }
    for path in sorted(root.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call) or ast.unparse(node.func) not in launchers:
                continue
            location = f"{path.name}:{node.lineno}"
            checked.append(location)
            if not any(
                kw.arg == "close_fds" and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in node.keywords
            ):
                failures.append(location)
    assert len(checked) >= 16
    assert not failures, f"subprocess launchers without explicit close_fds: {failures}"


@pytest.mark.skipif(os.name != "nt", reason="native handle inheritance")
def test_unrelated_subprocess_cannot_retain_job_pipe_handles(monkeypatch) -> None:
    original = windows_job_pipes.create_in_job
    unrelated = []

    def interleaved_create(*args, **kwargs):
        # Launch while the Job pipe's child handles are temporarily inheritable.
        # This local fixture intentionally remains alive after the Job exits.
        unrelated.append(subprocess.Popen(
            [sys.executable, "-I", "-c", "import time; time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        ))
        return original(*args, **kwargs)

    monkeypatch.setattr(windows_job_pipes, "create_in_job", interleaved_create)
    try:
        with WindowsJob() as job:
            with windows_job_pipes.create_in_job_with_pipes(
                job, Path(sys.executable), ["-I", "-c", "print('ready', flush=True)"]
            ) as pipes:
                from remote_mcp_commander.agent.windows_job_async import _Capture, _PipeReader
                import time

                pipes.stdin.close()
                assert pipes.process.wait(15000) == 0
                job.close()
                reader = _PipeReader()
                stdout = _Capture(1024)
                stderr = _Capture(1024)
                deadline = time.monotonic() + 5
                while not (stdout.eof and stderr.eof) and time.monotonic() < deadline:
                    reader.drain_once(pipes.stdout, stdout)
                    reader.drain_once(pipes.stderr, stderr)
                    time.sleep(0.01)
                assert stdout.eof and stderr.eof
                assert stdout.data.strip() == b"ready"
                assert unrelated[0].poll() is None
    finally:
        for process in unrelated:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
