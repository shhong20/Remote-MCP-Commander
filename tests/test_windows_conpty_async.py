import asyncio
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from threading import Event, get_ident

import pytest

from remote_mcp_commander.agent import windows_conpty_async as engine
from remote_mcp_commander.agent.windows_job_input import NativeInputResult


@pytest.mark.asyncio
async def test_owner_thread_and_cleanup_slot(monkeypatch) -> None:
    cleanup = Event()
    entered_cleanup = Event()
    owner_ids = []

    class FakeConsole:
        pid = 123

        def output(self):
            return b"ready", False

        def wait(self, _):
            return None

        def resize(self, columns, rows):
            owner_ids.append(get_ident())

        async def write_input(self, data, *, timeout_s):
            owner_ids.append(get_ident())
            return NativeInputResult(len(data))

        def close_input(self):
            owner_ids.append(get_ident())

    @contextmanager
    def fake(*args, **kwargs):
        owner_ids.append(get_ident())
        try:
            yield FakeConsole()
        finally:
            entered_cleanup.set()
            cleanup.wait(5)
            owner_ids.append(get_ident())

    monkeypatch.setattr(engine, "open_local_conpty", fake)
    manager = engine.LocalConPtySessionManager(max_active=1, history_limit=1)
    session = manager.start("first", Path(sys.executable), [])
    try:
        assert (await session.wait_ready()).state == "running"
        assert (await session.write_input(b"hi")).accepted_bytes == 2
        await session.resize(100, 30)
        await session.close_input()
        assert session.snapshot().columns == 100
        session.request_stop()
        with pytest.raises(TimeoutError):
            await session.wait(timeout_s=0.15)
        assert entered_cleanup.is_set() and session.snapshot().state == "closing"
        assert session.active
        with pytest.raises(RuntimeError, match="active"):
            manager.start("second", Path(sys.executable), [])
        cleanup.set()
        assert (await session.wait()).state == "cancelled"
        second = manager.start("second", Path(sys.executable), [])
        assert manager.get("second") is second
        with pytest.raises(KeyError):
            manager.get("first")
    finally:
        cleanup.set()
        await manager.close_all()
    assert owner_ids[0] != get_ident()
    assert len(set(owner_ids[:5])) == 1
    with pytest.raises(RuntimeError, match="closed"):
        manager.start("third", Path(sys.executable), [])


@pytest.mark.asyncio
async def test_start_failure_and_session_timeout(monkeypatch) -> None:
    @contextmanager
    def fail(*args, **kwargs):
        raise OSError("private path")
        yield  # pragma: no cover

    monkeypatch.setattr(engine, "open_local_conpty", fail)
    manager = engine.LocalConPtySessionManager()
    session = manager.start("failed", Path(sys.executable), [])
    result = await session.wait()
    assert result.state == "failed" and result.error == "OSError"

    class FakeConsole:
        pid = 123

        def output(self):
            return b"", False

        def wait(self, _):
            return None

    @contextmanager
    def fake(*args, **kwargs):
        yield FakeConsole()

    monkeypatch.setattr(engine, "open_local_conpty", fake)
    session = manager.start("timeout", Path(sys.executable), [], timeout_s=0.05)
    assert (await session.wait()).state == "timed_out"
    await manager.close_all()


@pytest.mark.asyncio
async def test_cancelled_input_stops_owner(monkeypatch) -> None:
    started = Event()

    class FakeConsole:
        pid = 123

        def output(self):
            return b"", False

        def wait(self, _):
            return None

        async def write_input(self, data, *, timeout_s):
            started.set()
            await asyncio.sleep(30)

    @contextmanager
    def fake(*args, **kwargs):
        yield FakeConsole()

    monkeypatch.setattr(engine, "open_local_conpty", fake)
    manager = engine.LocalConPtySessionManager()
    session = manager.start("input", Path(sys.executable), [])
    try:
        await session.wait_ready()
        task = asyncio.create_task(session.write_input(b"hi"))
        deadline = asyncio.get_running_loop().time() + 3
        while not started.is_set():
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.02)
        with pytest.raises(RuntimeError, match="active"):
            await session.resize(100, 30)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert (await session.wait()).state == "cancelled"
    finally:
        await manager.close_all()


_NATIVE = """
import asyncio
import sys
from pathlib import Path
from remote_mcp_commander.agent.windows_conpty_async import LocalConPtySessionManager

async def main():
    manager = LocalConPtySessionManager()
    try:
        script = (
            "import time; print('READY', flush=True); value = input(); "
            "print('GOT:' + value.upper(), flush=True); time.sleep(0.5)"
        )
        session = manager.start("interactive", Path(sys.executable), ["-I", "-c", script])
        assert (await session.wait_ready()).state == "running"
        deadline = asyncio.get_running_loop().time() + 10
        while b"READY" not in session.snapshot().output:
            assert session.active
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.02)
        await session.resize(100, 30)
        result = await session.write_input(b"alpha\\r")
        assert result.accepted_bytes == 6
        final = await session.wait(timeout_s=15)
        assert final.state == "completed" and final.returncode == 0, final
        assert b"GOT:ALPHA" in final.output, final
        sleeper = manager.start(
            "timeout", Path(sys.executable), ["-I", "-c", "import time; time.sleep(60)"],
            timeout_s=0.5,
        )
        assert (await sleeper.wait(timeout_s=15)).state == "timed_out"
        sleeper = manager.start(
            "cancel", Path(sys.executable), ["-I", "-c", "import time; time.sleep(60)"],
        )
        assert (await sleeper.wait_ready()).state == "running"
        assert (await sleeper.cancel(timeout_s=15)).state == "cancelled"
    finally:
        await manager.close_all()

asyncio.run(main())
"""


@pytest.mark.skipif(os.name != "nt", reason="native Windows async ConPTY")
def test_native_async_conpty() -> None:
    result = subprocess.run(
        [sys.executable, "-c", _NATIVE],
        capture_output=True, timeout=60, close_fds=True, check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout == b""
