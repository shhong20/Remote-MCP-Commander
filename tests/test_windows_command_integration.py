import asyncio
import os
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from remote_mcp_commander.agent import executor, native_commands
from remote_mcp_commander.agent.one_shot import OneShotCommandDispatcher
from remote_mcp_commander.agent.windows_job_async import NativeJobResult
from remote_mcp_commander.protocol import CommandRequest, CommandResult


@pytest.fixture
def windows_route(monkeypatch):
    monkeypatch.setattr(executor, "is_windows", lambda: True)
    monkeypatch.setattr(native_commands, "is_windows", lambda: True)
    monkeypatch.setattr(executor, "resolve_generic_executable", lambda *a, **kw: "hostname.exe")
    fallback = AsyncMock(side_effect=AssertionError("uncontained fallback"))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fallback)
    return fallback


@pytest.mark.asyncio
async def test_native_route_preserves_result_contract(monkeypatch, windows_route) -> None:
    capture = AsyncMock(return_value=NativeJobResult(
        1, b"partial", b"error", True, False, True,
    ))
    monkeypatch.setattr(executor, "run_job_capture", capture)
    result = await executor.execute_argv(
        "request", ["hostname"], allowlist={"hostname"}, timeout_s=2, max_output_bytes=1024,
    )
    capture.assert_awaited_once_with(
        Path("hostname.exe"), [], timeout_s=2, max_output_bytes=1024,
    )
    assert result.request_id == "request"
    assert result.returncode == 1 and result.timed_out
    assert result.stdout == "partial" and result.stderr == "error"
    assert result.stdout_truncated and not result.stderr_truncated
    assert result.error == "execution timed out"
    windows_route.assert_not_awaited()


@pytest.mark.asyncio
async def test_native_route_fails_closed(monkeypatch, windows_route) -> None:
    capture = AsyncMock(side_effect=OSError("job creation failed"))
    monkeypatch.setattr(executor, "run_job_capture", capture)
    result = await executor.execute_argv(
        "request", ["hostname"], allowlist={"hostname"}, timeout_s=2, max_output_bytes=1024,
    )
    assert result.rejected and result.returncode is None
    assert "Windows native execution failed" in (result.error or "")
    windows_route.assert_not_awaited()


@pytest.mark.asyncio
async def test_native_route_does_not_expand_policy(monkeypatch, windows_route) -> None:
    capture = AsyncMock(side_effect=AssertionError("policy bypass"))
    monkeypatch.setattr(executor, "run_job_capture", capture)
    for argv, allowlist, cwd, env in [
        (["hostname"], {"whoami"}, None, {}),
        (["hostname", "arg"], {"hostname"}, None, {}),
        (["hostname"], {"hostname"}, ".", {}),
        (["hostname"], {"hostname"}, None, {"X": "1"}),
        (["powershell"], {"powershell"}, None, {}),
    ]:
        result = await executor.execute_argv(
            "request", argv, allowlist=allowlist, timeout_s=2, max_output_bytes=1024,
            policy_mode="personal", cwd=cwd, env_overrides=env,
        )
        assert result.rejected
    capture.assert_not_awaited()
    windows_route.assert_not_awaited()


def _dispatcher() -> OneShotCommandDispatcher:
    return OneShotCommandDispatcher(
        allowlist={"hostname", "whoami"}, timeout_s=5, max_output_bytes=1024,
        max_active=4, exec_search_path="", policy_mode="hardened", child_env={},
    )


@pytest.mark.asyncio
async def test_disconnect_cancellation_reaches_job_capture(monkeypatch, windows_route) -> None:
    started = asyncio.Event()
    cleaned = asyncio.Event()

    async def capture(*args, **kwargs):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleaned.set()

    monkeypatch.setattr(executor, "run_job_capture", capture)
    dispatcher = _dispatcher()
    send = AsyncMock()
    try:
        assert await dispatcher.submit(
            CommandRequest(request_id="cancel", argv=["hostname"]), send,
        )
        await asyncio.wait_for(started.wait(), 2)
        await asyncio.wait_for(dispatcher.cancel_all(), 2)
        assert cleaned.is_set()
        assert dispatcher.active_count == 0
        send.assert_not_awaited()
        windows_route.assert_not_awaited()
    finally:
        await dispatcher.cancel_all()


@pytest.mark.skipif(os.name != "nt", reason="native Windows dispatch")
@pytest.mark.asyncio
async def test_real_windows_dispatch_concurrent_read_only_commands(monkeypatch) -> None:
    fallback = AsyncMock(side_effect=AssertionError("uncontained fallback"))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fallback)
    dispatcher = _dispatcher()
    queue: asyncio.Queue[CommandResult] = asyncio.Queue()

    async def send(payload: str) -> None:
        queue.put_nowait(CommandResult.model_validate_json(payload))

    try:
        for name in ("hostname", "whoami"):
            assert await dispatcher.submit(CommandRequest(request_id=name, argv=[name]), send)
        results = {
            result.request_id: result
            for result in await asyncio.wait_for(
                asyncio.gather(queue.get(), queue.get()), timeout=15,
            )
        }
        assert set(results) == {"hostname", "whoami"}
        for result in results.values():
            assert result.returncode == 0 and not result.rejected, result.error
            assert result.stdout.strip()
        fallback.assert_not_awaited()
    finally:
        await dispatcher.cancel_all()
