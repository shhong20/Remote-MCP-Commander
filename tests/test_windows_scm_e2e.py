"""Real SCM + loopback protocol E2E, opt-in on disposable hosted Windows only."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from mcp import Client

from remote_mcp_commander.agent import main as agent_main
from remote_mcp_commander.agent.windows_scm import query_service
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.gateway.approvals import windows_service_control_target
from remote_mcp_commander.gateway.client import GatewayAPIError, GatewayClient
from remote_mcp_commander.mcp_server import build_mcp

_AGENT = "scm-e2e-ci"
_PREFIX = "RemoteMcpCommanderCi_"
_SOURCE = """
using System;
using System.ServiceProcess;
public sealed class Fixture : ServiceBase {
    public Fixture(string name) { ServiceName = name; CanStop = true; }
    protected override void OnStart(string[] args) {}
    protected override void OnStop() {}
    public static void Main(string[] args) {
        ServiceBase.Run(new Fixture(args[0]));
    }
}
"""


def _ci_only():
    return (
        os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_OS") == "Windows"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("COMMANDER_CI_DISPOSABLE_SCM") == "1"
    )


def _sc(action, name, *args, check=True):
    assert _ci_only() and name.startswith(_PREFIX) and len(name) == len(_PREFIX) + 16
    exe = Path(os.environ["SystemRoot"]) / "System32" / "sc.exe"
    return subprocess.run(
        [str(exe), action, name, *args], check=check,
        capture_output=True, timeout=25,
    )


def _wait_state(name, state):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if query_service(name).state == state:
            return
        time.sleep(0.1)
    raise AssertionError(f"fixture did not reach {state}")


def _remove(name):
    # Only a successfully created, unique fixture may be removed.
    state = query_service(name).state
    if state != "stopped":
        _sc("stop", name, check=False)
        _wait_state(name, "stopped")
    _sc("delete", name)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            query_service(name)
        except OSError as exc:
            if exc.winerror == 1060:
                return
            if exc.winerror != 1072:
                raise
        time.sleep(0.1)
    raise AssertionError("fixture service was not removed")


async def _until(predicate, timeout=20):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.05)


async def _issue(http, settings, name, action, expected):
    response = await http.post(
        "/api/v1/approvals",
        headers={"Authorization": f"Bearer {settings.approval_admin_token}"},
        json={
            "agent_id": _AGENT, "operation": f"service.windows_scm.{action}",
            "target": windows_service_control_target(name, action, expected),
        },
    )
    assert response.status_code == 201, "fixture approval issuance failed"
    ticket = response.json()
    return {key: ticket[key] for key in ("approval_id", "approval_secret")}


async def _exercise(settings, primary, dependent):
    client = GatewayClient(settings)
    info = await client.device_info(_AGENT)
    assert "service.control_windows_scm" in info.capabilities
    assert "service.action" not in info.capabilities
    assert (await client.service_status(_AGENT, primary)).sub_state == "stopped"
    async with httpx.AsyncClient(
        base_url=settings.gateway_http,
        headers={"Authorization": f"Bearer {settings.control_token}"},
        timeout=35, trust_env=False,
    ) as http:
        start = await _issue(http, settings, primary, "start", "stopped")
        # A different expected state cannot consume the valid grant.
        with pytest.raises(GatewayAPIError) as exc:
            await client.windows_service_control(
                _AGENT, primary, "start", "running", **start,
            )
        assert exc.value.status_code == 403
        async with Client(build_mcp(settings)) as mcp:
            result = await mcp.call_tool("windows_service_control", {
                "agent_id": _AGENT, "name": primary, "action": "start",
                "expected_state": "stopped", **start,
            })
            assert not result.is_error, "MCP fixture start failed"
        assert query_service(primary).state == "running"
        with pytest.raises(GatewayAPIError) as exc:
            await client.windows_service_control(
                _AGENT, primary, "start", "stopped", **start,
            )
        assert exc.value.status_code == 403

        restart = await _issue(http, settings, primary, "restart", "running")
        result = await client.windows_service_control(
            _AGENT, primary, "restart", "running", **restart,
        )
        assert result.outcome == "completed" and result.dispatched is True, result
        assert result.initial_state == result.final_state == "running"
        assert query_service(primary).state == "running"

        # A configured dependency is prohibited even if already running.
        blocked_start = await _issue(http, settings, dependent, "start", "stopped")
        result = await client.windows_service_control(
            _AGENT, dependent, "start", "stopped", **blocked_start,
        )
        assert result.outcome == "rejected" and result.dispatched is False, result
        assert query_service(dependent).state == "stopped"

        # Local fixture setup only, never a remotely exposed bypass.
        await asyncio.to_thread(_sc, "start", dependent)
        await asyncio.to_thread(_wait_state, dependent, "running")
        blocked_stop = await _issue(http, settings, primary, "stop", "running")
        result = await client.windows_service_control(
            _AGENT, primary, "stop", "running", **blocked_stop,
        )
        assert result.outcome == "rejected" and result.dispatched is False, result
        assert query_service(primary).state == query_service(dependent).state == "running"
        await asyncio.to_thread(_sc, "stop", dependent)
        await asyncio.to_thread(_wait_state, dependent, "stopped")

        stop = await _issue(http, settings, primary, "stop", "running")
        result = await client.windows_service_control(
            _AGENT, primary, "stop", "running", **stop,
        )
        assert result.outcome == "completed" and result.final_state == "stopped", result
        assert query_service(primary).state == "stopped"
        noop = await _issue(http, settings, primary, "stop", "stopped")
        result = await client.windows_service_control(
            _AGENT, primary, "stop", "stopped", **noop,
        )
        assert result.outcome == "no_change" and result.dispatched is False, result

        audit = settings.audit_file.read_text(encoding="utf-8")
        assert "approval_consumed" in audit and "windows_service_control" in audit
        for ticket in (start, restart, blocked_start, blocked_stop, stop, noop):
            assert ticket["approval_secret"] not in audit


async def _run(root, primary, dependent):
    assert _ci_only()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        port = listener.getsockname()[1]
        settings = Settings(
            _env_file=None, agent_id=_AGENT,
            agent_token=secrets.token_hex(32), control_token=secrets.token_hex(32),
            approval_admin_token=secrets.token_hex(32), operation_mode="personal",
            windows_scm_read_enabled=True, windows_scm_control_enabled=True,
            windows_scm_control_services_json=json.dumps([primary, dependent]),
            exec_timeout_s=20, request_timeout_s=30,
            gateway_ws=f"ws://127.0.0.1:{port}/ws/agent/{_AGENT}",
            gateway_http=f"http://127.0.0.1:{port}",
            registry_path=str(root / "registry.json"), audit_path=str(root / "audit.jsonl"),
            operator_config_path=str(root / "operator.json"), mcp_transport="stdio",
        )
        settings.validate_gateway_security()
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
            await _exercise(settings, primary, dependent)
            assert not agent_task.done()
        finally:
            try:
                if agent_task is not None:
                    agent_task.cancel()
                    result = await asyncio.gather(agent_task, return_exceptions=True)
                    if isinstance(result[0], BaseException) and not isinstance(
                        result[0], asyncio.CancelledError,
                    ):
                        raise RuntimeError("Agent failed during SCM test") from result[0]
            finally:
                server.should_exit = True
                await asyncio.wait_for(gateway_task, 15)
                gateway.app.dependency_overrides.pop(original, None)
                gateway.get_settings = original


@pytest.mark.skipif(not _ci_only(), reason="requires explicit disposable hosted Windows CI")
def test_windows_scm_disposable_service_loopback(tmp_path: Path):
    assert _ci_only()
    source = tmp_path / "fixture.cs"
    source.write_text(_SOURCE, encoding="utf-8")
    binary = tmp_path / "fixture.exe"
    compiler = (
        Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64"
        / "v4.0.30319" / "csc.exe"
    )
    assert compiler.is_file(), "hosted runner .NET Framework compiler missing"
    subprocess.run(
        [str(compiler), "/nologo", "/target:exe", "/r:System.ServiceProcess.dll",
         f"/out:{binary}", str(source)],
        check=True, capture_output=True, timeout=30,
    )
    primary, dependent = (_PREFIX + secrets.token_hex(8) for _ in range(2))
    created = []
    try:
        for name, extra in ((primary, []), (dependent, ["depend=", primary])):
            _sc(
                "create", name, "binPath=", f'"{binary}" {name}',
                "type=", "own", "start=", "demand", *extra,
            )
            created.append(name)
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), str(tmp_path),
             primary, dependent],
            capture_output=True, timeout=180, close_fds=True, check=False,
        )
        assert result.returncode == 0, (
            result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
        )
    finally:
        errors = []
        for name in reversed(created):
            try:
                _remove(name)
            except (OSError, subprocess.SubprocessError, AssertionError) as exc:
                errors.append(f"{name}: {type(exc).__name__}")
        assert not errors, "fixture cleanup failed: " + ", ".join(errors)


if __name__ == "__main__":
    asyncio.run(_run(Path(sys.argv[1]), sys.argv[2], sys.argv[3]))
