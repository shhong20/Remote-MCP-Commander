import asyncio
import json
import sys
from threading import Event

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from remote_mcp_commander.agent import capabilities, system_ops
from remote_mcp_commander.agent.macos_launchd import LaunchdEnumeration, LaunchdListEntry
from remote_mcp_commander.agent.platform_adapter import adapter_for
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.protocol import (
    LaunchdListBody,
    LaunchdListRequest,
    LaunchdListResult,
    LaunchdStatusRequest,
)


def settings(**kwargs):
    options = dict(
        operation_mode="personal", macos_launchd_read_enabled=True,
        macos_launchd_list_enabled=True,
    )
    options.update(kwargs)
    return Settings(_env_file=None, **options)


def request(**kwargs):
    options = dict(request_id="r", domain="gui", limit=1)
    options.update(kwargs)
    return LaunchdListRequest(**options)


@pytest.mark.asyncio
async def test_agent_list_policy_and_capability(monkeypatch):
    adapter = adapter_for("Darwin", "posix")
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities.os, "access", lambda *_: True)
    calls = []

    def enumerate_services(domain, *, limit, timeout):
        calls.append((domain, limit, timeout))
        return LaunchdEnumeration((LaunchdListEntry("fixture", 42),), True, True)

    monkeypatch.setattr(system_ops, "enumerate_launchd_services", enumerate_services)
    for disabled in (
        settings(operation_mode="hardened"), settings(macos_launchd_read_enabled=False),
        settings(macos_launchd_list_enabled=False),
    ):
        assert "service.list_macos_launchd" not in capabilities.detect_capabilities(disabled, [])
        result = await system_ops.list_launchd_services(request(), disabled)
        assert result.rejected and result.error == "disabled"
    assert not calls
    assert "service.list_macos_launchd" in capabilities.detect_capabilities(settings(), [])
    result = await system_ops.list_launchd_services(request(), settings())
    assert not result.rejected and result.truncated and result.unparsed
    assert result.services[0].pid == 42 and calls[0][:2] == ("gui", 1)
    assert 0.1 <= calls[0][2] <= 10 + 1e-9
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Linux", "posix"))
    assert (await system_ops.list_launchd_services(request(), settings())).rejected
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_list_timeout_keeps_status_lock(monkeypatch):
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Darwin", "posix"))
    entered, release = Event(), Event()

    def enumerate_services(*args, **kwargs):
        entered.set()
        release.wait(5)
        return LaunchdEnumeration((), False, False)

    monkeypatch.setattr(system_ops, "enumerate_launchd_services", enumerate_services)
    task = asyncio.create_task(system_ops.list_launchd_services(
        request(), settings(exec_timeout_s=0.25),
    ))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        result = await task
        assert result.rejected and result.error == "timed_out"
        status = await system_ops.launchd_service_status(
            LaunchdStatusRequest(request_id="s", label="fixture"), settings(),
        )
        assert status.rejected and status.error == "busy"
    finally:
        release.set()
        async with asyncio.timeout(3):
            while system_ops._LAUNCHD_QUERY_LOCK.locked():
                await asyncio.sleep(0.01)
        await task


@pytest.mark.parametrize("invalid", [
    {"services": [{"label": "bad/label"}]},
    {"services": [{"label": "fixture", "pid": 0}]},
    {"services": [{"label": "same"}, {"label": "same"}]},
    {"error": "private native error"},
    {"rejected": True, "error": "disabled", "truncated": True},
])
def test_strict_list_projection(invalid):
    with pytest.raises(ValidationError):
        LaunchdListResult(request_id="r", domain="system", **invalid)


@pytest.mark.asyncio
async def test_gateway_list_policy_and_bounds(monkeypatch):
    identifier = "launchd-list-ci"
    sent = []
    oversized = False
    wrong_domain = False

    class Socket:
        async def send_text(self, raw):
            payload = json.loads(raw)
            sent.append(payload)
            services = [{"label": "fixture", "pid": 42}]
            if oversized:
                services.append({"label": "second"})
            reply = LaunchdListResult(
                request_id=payload["request_id"],
                domain="user" if wrong_domain else payload["domain"],
                services=services, truncated=True, unparsed=True,
            )
            connection.pending[payload["request_id"]].set_result(reply)

    connection = gateway.AgentConnection(
        websocket=Socket(), platform="macOS-15.0-arm64",  # type: ignore[arg-type]
    )
    gateway.connections[identifier] = connection
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    body = LaunchdListBody(limit=1)
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_services(
                identifier, body, settings(macos_launchd_list_enabled=False),
            )
        assert exc.value.status_code == 403
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_services(identifier, body, settings())
        assert exc.value.status_code == 409
        connection.capabilities = ["service.list_macos_launchd"]
        connection.platform = "Linux"
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_services(identifier, body, settings())
        assert exc.value.status_code == 409 and not sent
        connection.platform = "Darwin-24.0.0"
        result = await gateway.get_launchd_services(identifier, body, settings())
        assert len(result.services) == 1 and result.unparsed and result.truncated
        assert set(sent[0]) == {"type", "request_id", "domain", "limit"}
        oversized = True
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_services(identifier, body, settings())
        assert exc.value.status_code == 502
        oversized = False
        wrong_domain = True
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_services(identifier, body, settings())
        assert exc.value.status_code == 502 and not connection.pending
    finally:
        gateway.connections.pop(identifier, None)


@pytest.mark.skipif(sys.platform != "darwin", reason="native macOS launchctl")
@pytest.mark.asyncio
async def test_real_agent_list():
    result = await system_ops.list_launchd_services(
        request(domain="system", limit=10), settings(exec_timeout_s=15),
    )
    assert not result.rejected and 0 < len(result.services) <= 10, result
