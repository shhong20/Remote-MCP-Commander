"""Internal Windows pipe owner for creation-time Job-associated processes."""
from __future__ import annotations

import os
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import BinaryIO

from remote_mcp_commander.agent.windows_job import WindowsJob
from remote_mcp_commander.agent.windows_job_launch import CreatedJobProcess, create_in_job

# Serialize the temporary inheritable-handle window within this launcher.
_PIPE_LAUNCH_LOCK = Lock()


@dataclass
class JobProcessPipes:
    process: CreatedJobProcess
    stdin: BinaryIO
    stdout: BinaryIO
    stderr: BinaryIO
    _resources: ExitStack

    def close(self) -> None:
        """Close owned streams and the process handle, not the caller's job."""
        self._resources.close()

    def __enter__(self) -> JobProcessPipes:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _open_pipe(
    parent: ExitStack, child: ExitStack, *, input_pipe: bool
) -> tuple[BinaryIO, int]:
    import msvcrt

    read_fd, write_fd = os.pipe()
    parent_fd, child_fd = (write_fd, read_fd) if input_pipe else (read_fd, write_fd)
    child.callback(os.close, child_fd)
    try:
        # Use binary unbuffered streams so cleanup never flushes pending input.
        os.set_inheritable(parent_fd, False)
        stream = os.fdopen(parent_fd, "wb" if input_pipe else "rb", buffering=0)
    except BaseException:
        os.close(parent_fd)
        raise
    parent.enter_context(stream)
    os.set_inheritable(child_fd, True)
    return stream, msvcrt.get_osfhandle(child_fd)


def create_in_job_with_pipes(
    job: WindowsJob, executable: Path, args: list[str]
) -> JobProcessPipes:
    """Return separate binary streams with explicitly whitelisted child handles.

    The caller owns the job and must close it before abandoning active I/O.
    This blocking primitive is not yet an asyncio or MCP execution adapter.
    """
    if os.name != "nt":
        raise OSError("Windows Job pipes are unavailable")
    with _PIPE_LAUNCH_LOCK, ExitStack() as parent, ExitStack() as child:
        stdin, stdin_handle = _open_pipe(parent, child, input_pipe=True)
        stdout, stdout_handle = _open_pipe(parent, child, input_pipe=False)
        stderr, stderr_handle = _open_pipe(parent, child, input_pipe=False)
        process = create_in_job(
            job, executable, args, _stdio_handles=(stdin_handle, stdout_handle, stderr_handle)
        )
        parent.enter_context(process)
        return JobProcessPipes(process, stdin, stdout, stderr, parent.pop_all())
