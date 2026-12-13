from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from remote_mcp_commander.agent.input_receipt import input_receipt
from remote_mcp_commander.agent.pty_ops import PtySessionManager
from remote_mcp_commander.agent.session_ops import CommandSessionManager
from remote_mcp_commander.agent.windows_conpty_sessions import WindowsPtySessionManager
from remote_mcp_commander.agent.windows_job_input import NativeInputResult
from remote_mcp_commander.config import Settings
from remote_mcp_commander.protocol import CommandSessionInputResult, PtySessionInputResult

SID = "a" * 32


@pytest.mark.parametrize("accepted,uncertain,expected", [
    (0, False, "not_sent"), (1, False, "partial"),
    (3, False, "complete"), (0, True, "uncertain"),
])
def test_receipt_states(accepted, uncertain, expected):
    receipt = input_receipt(3, accepted, uncertain=uncertain)
    assert receipt["delivery_status"] == expected
    assert receipt["accepted_bytes"] == accepted
    assert receipt["requested_bytes"] == 3


@pytest.mark.asyncio
async def test_pipe_timeout_is_uncertain_and_closes_input():
    manager = CommandSessionManager(
        allowlist=set(), timeout_s=5, max_output_bytes=1024,
    )
    writer = Mock()
    writer.drain = AsyncMock(side_effect=TimeoutError)
    session = SimpleNamespace(
        process=SimpleNamespace(stdin=writer), state="running", stdin_closed=False,
    )
    manager._sessions[SID] = session
    result = await manager.write_input("r", SID, "한")
    assert result.rejected and result.timed_out and result.delivery_status == "uncertain"
    assert result.requested_bytes == 3 and session.stdin_closed
    writer.transport.abort.assert_called_once()
    writer.write.assert_called_once_with("한".encode())
    denied = await manager.write_input("r2", SID, "한")
    assert denied.delivery_status == "not_sent"
    assert writer.write.call_count == 1


@pytest.mark.asyncio
async def test_pty_partial_utf8_write(monkeypatch):
    manager = PtySessionManager(
        allowlist=set(), timeout_s=5, max_output_bytes=1024, max_input_bytes=64,
    )
    manager._sessions[SID] = SimpleNamespace(state="running", master_fd=123)
    monkeypatch.setattr("remote_mcp_commander.agent.pty_ops.os.write", lambda fd, data: 1)
    result = await manager.input("r", SID, "한")
    assert result.delivery_status == "partial" and result.requested_bytes == 3
    assert result.accepted_bytes == 1 and not result.timed_out


@pytest.mark.asyncio
async def test_conpty_known_partial_vs_uncertain_timeout():
    manager = WindowsPtySessionManager(Settings(operation_mode="personal"))
    native = SimpleNamespace(
        write_input=AsyncMock(return_value=NativeInputResult(1, timed_out=True)),
    )
    manager._sessions[SID] = SimpleNamespace(accepts_input=True, native=native)
    partial = await manager.input("r", SID, "한")
    assert partial.delivery_status == "partial" and partial.timed_out
    assert partial.accepted_bytes == 1 and partial.requested_bytes == 3
    native.write_input.side_effect = TimeoutError("uncertain")
    uncertain = await manager.input("r2", SID, "한")
    assert uncertain.delivery_status == "uncertain" and uncertain.timed_out
    assert uncertain.rejected


@pytest.mark.parametrize("cls", [CommandSessionInputResult, PtySessionInputResult])
def test_old_input_receipts_are_compatible(cls):
    result = cls(request_id="r", session_id=SID, accepted_bytes=1)
    assert result.requested_bytes is None
    assert result.delivery_status is None and result.timed_out is None
