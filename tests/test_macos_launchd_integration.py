import asyncio
import json
import sys
from threading import Event

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from remote_mcp_commander.agent import capabilities, system_ops
from remote_mcp_commander.agent.macos_launchd import LaunchdObservation
from remote_mcp_commander.agent.platform_adapter import adapter_for
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.protocol import (
    LaunchdStatusBody,
    LaunchdStatusRequest,
    LaunchdStatusResult,
)


def settings(**kwargs):
    options = dict(operation_mode="personal", macos_launchd_read_enabled=True)
    options.update(kwargs)
    return Settings(_env_file=None, **options)


def request(**kwargs):
    options = dict(request_id="r", label="com.example.fixture", domain="gui")
    options.update(kwargs)
    return LaunchdStatusRequest(**options)


@pytest.mark.asyncio
async def test_agent_opt_in_and_capability(monkeypatch):
    adapter = adapter_for("Darwin", "posix")
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities.os, "access", lambda *_: True)
    calls = []

    def query(label, domain, *, timeout):
        calls.append((label, domain, timeout))
        return LaunchdObservation(label, domain, "running", 42)

    monkeypatch.setattr(system_ops, "query_launchd_service", query)
    for disabled in (settings(operation_mode="hardened"),
                     settings(macos_launchd_read_enabled=False)):
        assert "service.status_macos_launchd" not in capabilities.detect_capabilities(
            disabled, [],
        )
        result = await system_ops.launchd_service_status(request(), disabled)
        assert result.rejected and result.error == "disabled"
    assert not calls
    caps = capabilities.detect_capabilities(settings(), [])
    assert "service.status_macos_launchd" in caps
    assert "service.action" not in caps
    result = await system_ops.launchd_service_status(request(), settings())
    assert not result.rejected and result.pid == 42
    assert calls[0][:2] == ("com.example.fixture", "gui")
    assert 0.1 <= calls[0][2] <= 10 + 1e-9
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Linux", "posix"))
    assert (await system_ops.launchd_service_status(request(), settings())).rejected
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_launchd_timeout_keeps_worker_lock(monkeypatch):
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Darwin", "posix"))
    entered, release = Event(), Event()

    def query(label, domain, **kwargs):
        entered.set()
        release.wait(5)
        return LaunchdObservation(label, domain, "waiting", None)

    monkeypatch.setattr(system_ops, "query_launchd_service", query)
    task = asyncio.create_task(system_ops.launchd_service_status(
        request(), settings(exec_timeout_s=0.25),
    ))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        result = await task
        assert result.rejected and result.error == "timed_out"
        denied = await system_ops.launchd_service_status(request(), settings())
        assert denied.rejected and denied.error == "busy"
    finally:
        release.set()
        async with asyncio.timeout(3):
            while system_ops._LAUNCHD_QUERY_LOCK.locked():
                await asyncio.sleep(0.01)
        await task


@pytest.mark.parametrize("invalid", [
    {"state": "running"}, {"state": "waiting", "pid": 2},
    {"state": "private argument"}, {"error": "private native error"},
    {"rejected": True, "error": None},
])
def test_result_projection_strict(invalid):
    with pytest.raises(ValidationError):
        LaunchdStatusResult(request_id="r", label="fixture", **invalid)


@pytest.mark.asyncio
async def test_gateway_policy_identity_and_sanitized_response(monkeypatch):
    identifier = "launchd-ci"
    sent = []
    wrong_domain = False

    class Socket:
        async def send_text(self, raw):
            payload = json.loads(raw)
            sent.append(payload)
            reply = LaunchdStatusResult(
                request_id=payload["request_id"], label=payload["label"],
                domain="user" if wrong_domain else payload["domain"],
                state="running", pid=42,
            )
            connection.pending[payload["request_id"]].set_result(reply)

    connection = gateway.AgentConnection(
        websocket=Socket(), platform="macOS-15.0-arm64",  # type: ignore[arg-type]
    )
    gateway.connections[identifier] = connection
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    body = LaunchdStatusBody(label="com.example.fixture", domain="system")
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_status(
                identifier, body, settings(macos_launchd_read_enabled=False),
            )
        assert exc.value.status_code == 403
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_status(identifier, body, settings())
        assert exc.value.status_code == 409
        connection.capabilities = ["service.status_macos_launchd"]
        connection.platform = "Windows-11"
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_status(identifier, body, settings())
        assert exc.value.status_code == 409 and not sent
        connection.platform = "Darwin-24.0.0"
        result = await gateway.get_launchd_service_status(identifier, body, settings())
        assert result.state == "running" and result.pid == 42
        assert set(sent[0]) == {"type", "request_id", "label", "domain"}
        wrong_domain = True
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_status(identifier, body, settings())
        assert exc.value.status_code == 502 and not connection.pending
    finally:
        gateway.connections.pop(identifier, None)


@pytest.mark.skipif(sys.platform != "darwin", reason="native launchctl")
@pytest.mark.asyncio
async def test_real_agent_launchd_status():
    result = await system_ops.launchd_service_status(
        request(label="com.apple.logd", domain="system"), settings(),
    )
    assert not result.rejected and result.state != "unknown", result
