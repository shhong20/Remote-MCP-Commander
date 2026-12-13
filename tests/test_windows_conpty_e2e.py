"""Windows loopback E2E: real HTTP, WebSocket, Agent, MCP tool and ConPTY."""
from __future__ import annotations

import asyncio
import os
import secrets
import socket
import subprocess
import sys
from pathlib import Path

import httpx
import psutil
import pytest
import uvicorn
from mcp import Client

from remote_mcp_commander.agent import main as agent_main
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.gateway.client import GatewayAPIError, GatewayClient
from remote_mcp_commander.mcp_server import build_mcp
from remote_mcp_commander.policy import pty_approval_target

_AGENT = "conpty-ci"
_PROFILE = "windows-terminal-echo"


async def _until(predicate, *, timeout: float = 20):
    async with asyncio.timeout(timeout):
        while True:
            value = predicate()
            if value:
                return value
            await asyncio.sleep(0.05)


async def _issue(http: httpx.AsyncClient, settings: Settings) -> dict:
    response = await http.post(
        "/api/v1/approvals",
        headers={"Authorization": f"Bearer {settings.approval_admin_token}"},
        json={
            "agent_id": _AGENT, "operation": "pty.start",
            "target": pty_approval_target([_PROFILE]),
        },
    )
    assert response.status_code == 201, response.text
    ticket = response.json()
    return {
        "approval_id": ticket["approval_id"],
        "approval_secret": ticket["approval_secret"],
    }


async def _ready(client: GatewayClient, session_id: str):
    async with asyncio.timeout(15):
        while True:
            view = await client.pty_session_status(_AGENT, session_id)
            assert view.state == "running" and not view.rejected, view
            if "TERMINAL_READY" in view.output:
                return view
            await asyncio.sleep(0.05)


async def _dead(process: psutil.Process) -> None:
    await asyncio.to_thread(process.wait, 15)
    assert not process.is_running(), "ConPTY process survived cleanup"


async def _exercise(settings: Settings) -> None:
    client = GatewayClient(settings)
    info = await client.device_info(_AGENT)
    assert "command.pty_windows_fixed" in info.capabilities
    assert "command.pty_output_lines" in info.capabilities
    assert "command.session_signal" not in info.capabilities
    assert "service.list_windows_scm" in info.capabilities
    assert "service.config_windows_scm" in info.capabilities
    configuration = await client.windows_service_config(_AGENT, "EventLog")
    assert not configuration.rejected and configuration.configuration is not None, configuration
    assert configuration.configuration.binary_configured
    assert "service.action" not in info.capabilities
    page = await client.list_windows_services(_AGENT, limit=1)
    assert not page.rejected and len(page.services) == 1 and page.truncated
    status = await client.service_status(_AGENT, "EventLog")
    assert not status.rejected and status.id == "EventLog"
    async with Client(build_mcp(settings)) as mcp:
        result = await mcp.call_tool("list_windows_services", {"agent_id": _AGENT, "limit": 1})
        assert not result.is_error, "MCP SCM list failed"
    async with httpx.AsyncClient(
        base_url=settings.gateway_http,
        headers={"Authorization": f"Bearer {settings.control_token}"},
        timeout=20,
        trust_env=False,
    ) as http:
        discovery = await http.get(f"/api/v1/agents/{_AGENT}/commands/discovery")
        discovery.raise_for_status()
        assert discovery.json()["pty_available"] == [_PROFILE]
        denied = await http.post(
            "/api/v1/approvals",
            json={
                "agent_id": _AGENT, "operation": "pty.start",
                "target": pty_approval_target([_PROFILE]),
            },
        )
        assert denied.status_code == 401
        with pytest.raises(GatewayAPIError) as exc:
            await client.start_pty_session(_AGENT, [_PROFILE])
        assert exc.value.status_code == 403
        ticket = await _issue(http, settings)
        with pytest.raises(GatewayAPIError) as exc:
            await client.start_pty_session(_AGENT, [_PROFILE, "extra"], **ticket)
        assert exc.value.status_code == 403

        # Invoke the real MCP server tool via its in-process MCP client.
        # GatewayClient uses actual loopback HTTP, not a mocked transport.
        async with Client(build_mcp(settings)) as mcp:
            result = await mcp.call_tool(
                "start_pty", {"agent_id": _AGENT, "argv": [_PROFILE], **ticket},
            )
            assert not result.is_error, "MCP start_pty failed"
        sessions = await client.list_sessions(_AGENT, kind="pty")
        assert len(sessions.sessions) == 1
        sid = sessions.sessions[0].session_id
        ready = await _ready(client, sid)
        assert ready.pid
        assert ready.lifecycle_phase == "running" and ready.input_state == "enabled"
        assert sessions.sessions[0].input_state == "enabled"
        process = psutil.Process(ready.pid)
        with pytest.raises(GatewayAPIError) as exc:
            await client.start_pty_session(_AGENT, [_PROFILE], **ticket)
        assert exc.value.status_code == 403
        resized = await client.resize_pty_session(_AGENT, sid, columns=100, rows=30)
        assert not resized.rejected and (resized.columns, resized.rows) == (100, 30)
        assert (await client.discard_pty_session(_AGENT, sid)).rejected
        lines = await client.pty_session_output_lines(_AGENT, sid)
        assert not lines.rejected and not lines.eof
        offset = len((await client.pty_session_status(_AGENT, sid)).output)
        payload = "literal; not a command\r"
        written = await client.write_pty_input(_AGENT, sid, payload)
        assert not written.rejected and written.accepted_bytes == len(payload.encode())
        assert written.delivery_status == "complete"
        assert written.requested_bytes == written.accepted_bytes
        async with asyncio.timeout(15):
            while True:
                view = await client.pty_session_status(_AGENT, sid)
                assert view.state == "running", view
                if "ECHO: literal; not a command" in view.output:
                    break
                await asyncio.sleep(0.05)
        chars = await client.pty_session_output(
            _AGENT, sid, offset=offset, max_chars=65536,
        )
        assert not chars.rejected and "ECHO: literal; not a command" in chars.output
        assert chars.next_offset == offset + len(chars.output)
        ended = await client.cancel_pty_session(_AGENT, sid)
        assert not ended.rejected and ended.state == "cancelled", ended
        assert ended.lifecycle_phase == "finished" and ended.input_state == "closed"
        await _dead(process)
        assert (await client.pty_session_output_lines(_AGENT, sid)).eof
        assert (await client.write_pty_input(_AGENT, sid, "late\r")).rejected
        assert (await client.discard_pty_session(_AGENT, sid)).discarded

        # A second session proves that actual WebSocket disconnect closes
        # the native Job before the Agent is allowed to reconnect.
        second = await client.start_pty_session(
            _AGENT, [_PROFILE], **await _issue(http, settings),
        )
        assert not second.rejected
        ready = await _ready(client, second.session_id)
        process = psutil.Process(ready.pid)
        old = gateway.connections[_AGENT]
        await old.websocket.close(code=1012, reason="CI disconnect")
        await _until(
            lambda: gateway.connections.get(_AGENT)
            if gateway.connections.get(_AGENT) is not old else None,
            timeout=25,
        )
        await _dead(process)
        stale = await client.pty_session_status(_AGENT, second.session_id)
        assert stale.rejected
        assert not (await client.list_sessions(_AGENT, kind="pty")).sessions

        # Verify real audit persistence without exposing approval secrets.
        audit = settings.audit_file.read_text(encoding="utf-8")
        assert "approval_consumed" in audit and "pty_session_input_requested" in audit
        assert ticket["approval_secret"] not in audit
        assert "literal; not a command" not in audit


async def _run(root: Path) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        port = listener.getsockname()[1]
        settings = Settings(
            _env_file=None,
            agent_id=_AGENT,
            agent_token=secrets.token_hex(32),
            control_token=secrets.token_hex(32),
            approval_admin_token=secrets.token_hex(32),
            operation_mode="personal",
            windows_conpty_enabled=True,
            windows_scm_read_enabled=True,
            windows_scm_config_enabled=True,
            pty_allowed_executables=_PROFILE,
            pty_agent_policies_json='{"conpty-ci":["windows-terminal-echo"]}',
            pty_timeout_s=90,
            pty_max_active=1,
            gateway_ws=f"ws://127.0.0.1:{port}/ws/agent/{_AGENT}",
            gateway_http=f"http://127.0.0.1:{port}",
            registry_path=str(root / "registry.json"),
            audit_path=str(root / "audit.jsonl"),
            operator_config_path=str(root / "operator.json"),
            mcp_transport="stdio",
        )
        settings.validate_gateway_security()
        # Override only configuration, not any protocol or native execution.
        original = gateway.get_settings
        gateway.app.dependency_overrides[original] = lambda: settings
        gateway.get_settings = lambda: settings
        agent_main.get_settings = lambda: settings
        server = uvicorn.Server(uvicorn.Config(
            gateway.app, host="127.0.0.1", port=port, log_level="warning",
            access_log=False, timeout_graceful_shutdown=5,
        ))
        gateway_task = asyncio.create_task(server.serve(sockets=[listener]))
        agent_task = None
        try:
            await _until(lambda: server.started)
            agent_task = asyncio.create_task(agent_main.agent_loop())
            await _until(
                lambda: gateway.connections.get(_AGENT)
                and gateway.connections[_AGENT].platform,
            )
            await _exercise(settings)
            assert not agent_task.done()
        finally:
            try:
                if agent_task is not None:
                    agent_task.cancel()
                    result = await asyncio.gather(agent_task, return_exceptions=True)
                    if isinstance(result[0], BaseException) and not isinstance(
                        result[0], asyncio.CancelledError,
                    ):
                        raise RuntimeError("Agent failed during loopback test") from result[0]
            finally:
                server.should_exit = True
                await asyncio.wait_for(gateway_task, 15)
                gateway.app.dependency_overrides.pop(original, None)
                gateway.get_settings = original


@pytest.mark.skipif(os.name != "nt", reason="real Windows ConPTY and loopback wire E2E")
def test_windows_conpty_loopback_e2e(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), str(tmp_path)],
        capture_output=True, timeout=150, close_fds=True, check=False,
    )
    assert result.returncode == 0, (
        result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
    )


if __name__ == "__main__":
    asyncio.run(_run(Path(sys.argv[1])))
