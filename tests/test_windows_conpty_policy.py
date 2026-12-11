import os
import subprocess
import sys

import pytest

from remote_mcp_commander.agent.windows_conpty_policy import (
    WINDOWS_CONPTY_PROFILES,
    available_conpty_profiles,
    resolve_conpty_profile,
    validate_windows_conpty_profile,
)
from remote_mcp_commander.agent.windows_conpty_sessions import WindowsPtySessionManager
from remote_mcp_commander.config import Settings

_ID = "a" * 32


@pytest.mark.parametrize("argv", [
    [], ["cmd"], ["powershell"], ["windows-powershell", "engine-version"],
    ["hostname", "/?"], ["windows-terminal-echo", "payload"], ["C:\\Windows\\cmd.exe"],
])
def test_windows_terminal_rejects_arbitrary_commands(argv) -> None:
    assert validate_windows_conpty_profile(argv)


def test_profiles_are_explicit_and_disabled_by_default() -> None:
    settings = Settings(operation_mode="personal", pty_allowed_executables="hostname")
    assert not settings.windows_conpty_enabled
    assert settings.explicit_pty_executable_allowlist == {"hostname"}
    assert not available_conpty_profiles(
        enabled=False, personal_mode=True, allowlist=set(WINDOWS_CONPTY_PROFILES),
    )
    assert validate_windows_conpty_profile(["hostname"], cwd="C:\\")
    assert validate_windows_conpty_profile(["hostname"], env={"PATH": "bad"})
    with pytest.raises(PermissionError):
        resolve_conpty_profile(
            ["hostname"], enabled=False, personal_mode=True, allowlist={"hostname"},
        )


@pytest.mark.asyncio
async def test_start_requires_trusted_approval_and_local_opt_in() -> None:
    manager = WindowsPtySessionManager(Settings(operation_mode="personal"))
    result = await manager.start("r", _ID, ["hostname"])
    assert result.rejected and "approval" in result.error
    assert result.error_code == "policy_rejected"
    result = await manager.start("r", _ID, ["hostname"], approved_start=True)
    assert result.rejected and not manager.list_sessions(include_completed=True)
    assert (await manager.input("r", _ID, "x")).rejected
    await manager.cancel_all()


_NATIVE = """
import asyncio
from remote_mcp_commander.agent.windows_conpty_sessions import WindowsPtySessionManager
from remote_mcp_commander.config import Settings

async def main():
    settings = Settings(
        operation_mode="personal", windows_conpty_enabled=True,
        pty_allowed_executables="windows-terminal-echo,hostname", pty_timeout_s=20,
    )
    manager = WindowsPtySessionManager(settings)
    try:
        sid = "a" * 32
        start = await manager.start("r", sid, ["windows-terminal-echo"], approved_start=True)
        assert not start.rejected and start.state == "running", start
        deadline = asyncio.get_running_loop().time() + 10
        while "TERMINAL_READY" not in (await manager.status("r", sid)).output:
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.02)
        result = await manager.input("r", sid, "hello\\r")
        assert not result.rejected and result.accepted_bytes == 6, result
        while "ECHO: hello" not in (await manager.status("r", sid)).output:
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.02)
        assert not (await manager.resize("r", sid, columns=100, rows=30)).rejected
        assert (await manager.discard("r", sid)).rejected
        assert (await manager.input("r", sid, "exit\\r")).accepted_bytes == 5
        await manager.native.get(sid).wait(timeout_s=15)
        assert (await manager.status("r", sid)).state == "completed"
        assert (await manager.discard("r", sid)).discarded
        assert not manager.list_sessions(include_completed=True)
    finally:
        await manager.cancel_all()

asyncio.run(main())
"""


@pytest.mark.skipif(os.name != "nt", reason="native Windows terminal fixed profiles")
def test_native_policy_bound_terminal_echo() -> None:
    result = subprocess.run(
        [sys.executable, "-c", _NATIVE],
        capture_output=True, timeout=60, close_fds=True, check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout == b""


@pytest.mark.asyncio
async def test_legacy_request_and_windows_signal_fail_closed() -> None:
    from remote_mcp_commander.protocol import PtySessionStartRequest

    request = PtySessionStartRequest(request_id="r", session_id=_ID, argv=["hostname"])
    assert request.approved_start is False
    manager = WindowsPtySessionManager(Settings(operation_mode="personal"))
    result = await manager.start(
        request.request_id, request.session_id, request.argv,
        approved_start=request.approved_start,
    )
    assert result.rejected
    assert (await manager.signal_session("r", _ID, "term")).rejected
    assert not await manager.list_infos(include_completed=True)
    await manager.cancel_all()


@pytest.mark.asyncio
async def test_cleanup_timeout_is_not_reconnectable(monkeypatch) -> None:
    manager = WindowsPtySessionManager(Settings(operation_mode="personal"))

    async def stalled():
        raise TimeoutError("native owner still active")

    monkeypatch.setattr(manager.native, "close_all", stalled)
    with pytest.raises(RuntimeError, match="Agent must stop"):
        await manager.cancel_all()
