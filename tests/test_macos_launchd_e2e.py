"""Real launchd + loopback MCP E2E on disposable GitHub-hosted macOS only."""
from __future__ import annotations

import asyncio
import json
import os
import plistlib
import re
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import psutil
import pytest
import uvicorn
from mcp import Client

from remote_mcp_commander.agent import main as agent_main
from remote_mcp_commander.agent.macos_launchd import query_service
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.gateway.approvals import launchd_control_target
from remote_mcp_commander.gateway.client import GatewayAPIError, GatewayClient
from remote_mcp_commander.mcp_server import build_mcp

_AGENT = "launchd-e2e-ci"
_PREFIX = "org.remote-mcp-commander.ci."


def _ci_only():
    return (
        sys.platform == "darwin" and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_OS") == "macOS"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("COMMANDER_CI_DISPOSABLE_LAUNCHD") == "1"
        and os.getuid() == os.geteuid() and os.getuid() > 0
    )


def _domain():
    assert _ci_only()
    return f"gui/{os.getuid()}"


def _target(label):
    assert re.fullmatch(re.escape(_PREFIX) + r"[a-f0-9]{32}", label)
    return f"{_domain()}/{label}"


def _ctl(*args, check=True):
    assert _ci_only()
    return subprocess.run(
        ["/bin/launchctl", *args], check=check, capture_output=True,
        timeout=20, close_fds=True,
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
    )


def _remove(label):
    target = _target(label)
    # Only a randomly generated target with confirmed initial absence is used.
    if _ctl("print", target, check=False).returncode == 0:
        _ctl("bootout", target)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if _ctl("print", target, check=False).returncode != 0:
            _ctl("print", _domain())  # Do not confuse loss of domain with removal.
            return
        time.sleep(0.1)
    raise AssertionError("fixture launch agent was not removed")


async def _until(predicate, timeout=20):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.05)


async def _issue(http, settings, label, action, expected, pid=None):
    response = await http.post(
        "/api/v1/approvals",
        headers={"Authorization": f"Bearer {settings.approval_admin_token}"},
        json={
            "agent_id": _AGENT, "operation": f"service.macos_launchd.{action}",
            "target": launchd_control_target("gui", label, action, expected, pid),
        },
    )
    assert response.status_code == 201, "fixture approval issuance failed"
    ticket = response.json()
    return {key: ticket[key] for key in ("approval_id", "approval_secret")}


async def _exercise(settings, label, root):
    client = GatewayClient(settings)
    info = await client.device_info(_AGENT)
    assert {
        "service.status_macos_launchd", "service.list_macos_launchd",
        "service.config_macos_launchd", "service.control_macos_launchd",
    } <= set(info.capabilities)
    assert "service.action" not in info.capabilities
    initial = await client.launchd_service_status(_AGENT, label, "gui")
    assert not initial.rejected and initial.state in {"waiting", "not_running"}, initial
    assert initial.pid is None
    config = await client.launchd_service_config(_AGENT, label, "gui")
    assert not config.rejected and config.service_type == "launch_agent", config
    assert config.binary_configured is True
    page = await client.list_launchd_services(_AGENT, "gui", limit=500)
    assert not page.rejected and any(item.label == label for item in page.services), page
    async with httpx.AsyncClient(
        base_url=settings.gateway_http,
        headers={"Authorization": f"Bearer {settings.control_token}"},
        timeout=35, trust_env=False,
    ) as http:
        denied = await http.post(
            f"/api/v1/agents/{_AGENT}/services/macos/control",
            json={
                "label": label, "domain": "gui", "action": "start",
                "expected_state": initial.state,
                "approval_id": "not-issued-id", "approval_secret": "not-issued-secret",
            },
        )
        assert denied.status_code == 403
        start = await _issue(http, settings, label, "start", initial.state)
        wrong_state = "waiting" if initial.state == "not_running" else "not_running"
        with pytest.raises(GatewayAPIError) as exc:
            await client.launchd_service_control(
                _AGENT, label, "gui", "start", wrong_state, **start,
            )
        assert exc.value.status_code == 403

        async with Client(build_mcp(settings)) as mcp:
            result = await mcp.call_tool("launchd_service_control", {
                "agent_id": _AGENT, "label": label, "domain": "gui", "action": "start",
                "expected_state": initial.state, **start,
            })
            assert not result.is_error, "MCP launchd start failed"
        started = query_service(label, "gui")
        assert started.state == "running" and started.pid is not None, started
        old_process = psutil.Process(started.pid)
        # Record exact fixture process identities for parent-side cleanup verification.
        identities = [(old_process.pid, old_process.create_time())]
        (root / "fixture-pids.json").write_text(json.dumps(identities), encoding="utf-8")
        with pytest.raises(GatewayAPIError) as exc:
            await client.launchd_service_control(
                _AGENT, label, "gui", "start", initial.state, **start,
            )
        assert exc.value.status_code == 403

        stale_pid = started.pid + 1 if started.pid < 0x7FFFFFFF else started.pid - 1
        stale = await _issue(http, settings, label, "restart", "running", stale_pid)
        rejected = await client.launchd_service_control(
            _AGENT, label, "gui", "restart", "running", expected_pid=stale_pid, **stale,
        )
        assert rejected.outcome == "rejected" and rejected.dispatched is False, rejected
        assert query_service(label, "gui").pid == started.pid

        restart = await _issue(http, settings, label, "restart", "running", started.pid)
        with pytest.raises(GatewayAPIError) as exc:
            await client.launchd_service_control(
                _AGENT, label, "gui", "restart", "running", expected_pid=stale_pid, **restart,
            )
        assert exc.value.status_code == 403
        result = await client.launchd_service_control(
            _AGENT, label, "gui", "restart", "running", expected_pid=started.pid, **restart,
        )
        assert result.outcome == "completed" and result.dispatched is True, result
        assert result.initial_pid == started.pid and result.final_pid != started.pid
        final = query_service(label, "gui")
        assert final.state == "running" and final.pid == result.final_pid, final
        new_process = psutil.Process(final.pid)
        identities.append((new_process.pid, new_process.create_time()))
        (root / "fixture-pids.json").write_text(json.dumps(identities), encoding="utf-8")
        await _until(lambda: not old_process.is_running(), timeout=10)

        audit = settings.audit_file.read_text(encoding="utf-8")
        assert "approval_consumed" in audit and "launchd_service_control" in audit
        for ticket in (start, stale, restart):
            assert ticket["approval_secret"] not in audit


async def _run(root, label):
    assert _ci_only()
    _target(label)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        port = listener.getsockname()[1]
        settings = Settings(
            _env_file=None, agent_id=_AGENT,
            agent_token=secrets.token_hex(32), control_token=secrets.token_hex(32),
            approval_admin_token=secrets.token_hex(32), operation_mode="personal",
            macos_launchd_read_enabled=True, macos_launchd_list_enabled=True,
            macos_launchd_config_enabled=True, macos_launchd_control_enabled=True,
            macos_launchd_control_services_json=json.dumps([["gui", label]]),
            exec_timeout_s=15, request_timeout_s=30,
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
            await _exercise(settings, label, root)
            assert not agent_task.done()
        finally:
            try:
                if agent_task is not None:
                    agent_task.cancel()
                    result = await asyncio.gather(agent_task, return_exceptions=True)
                    if isinstance(result[0], BaseException) and not isinstance(
                        result[0], asyncio.CancelledError,
                    ):
                        raise RuntimeError("Agent failed during launchd test") from result[0]
            finally:
                server.should_exit = True
                await asyncio.wait_for(gateway_task, 15)
                gateway.app.dependency_overrides.pop(original, None)
                gateway.get_settings = original


def _assert_processes_gone(root):
    path = root / "fixture-pids.json"
    if not path.exists():
        return
    identities = json.loads(path.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        alive = []
        for pid, created_at in identities:
            try:
                process = psutil.Process(pid)
                if process.create_time() == created_at and process.is_running():
                    alive.append(pid)
            except psutil.NoSuchProcess:
                continue
        if not alive:
            return
        time.sleep(0.1)
    raise AssertionError("fixture process survived launchd cleanup")


@pytest.mark.skipif(not _ci_only(), reason="requires explicit disposable hosted macOS CI")
def test_macos_launchd_disposable_service_loopback(tmp_path: Path):
    assert _ci_only()
    domain = _domain()
    _ctl("print", domain)
    label = _PREFIX + secrets.token_hex(16)
    target = _target(label)
    assert _ctl("print", target, check=False).returncode != 0
    plist = tmp_path / (label + ".plist")
    # No external binaries, script execution, network, or persistent install.
    with plist.open("xb") as stream:
        plistlib.dump({
            "Label": label, "Program": "/bin/sleep",
            "ProgramArguments": ["/bin/sleep", "300"],
            "RunAtLoad": False, "KeepAlive": False,
        }, stream)
    plist.chmod(0o600)
    try:
        _ctl("bootstrap", domain, str(plist))
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), str(tmp_path), label],
            capture_output=True, timeout=120, close_fds=True, check=False,
        )
        assert result.returncode == 0, (
            result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
        )
    finally:
        try:
            _remove(label)
            _assert_processes_gone(tmp_path)
        finally:
            plist.unlink(missing_ok=True)


if __name__ == "__main__":
    asyncio.run(_run(Path(sys.argv[1]), sys.argv[2]))
