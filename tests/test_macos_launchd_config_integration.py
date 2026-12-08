import asyncio
import json
import sys
from threading import Event

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from remote_mcp_commander.agent import capabilities, system_ops
from remote_mcp_commander.agent.macos_launchd import LaunchdConfiguration
from remote_mcp_commander.agent.platform_adapter import adapter_for
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.protocol import (
    LaunchdConfigBody,
    LaunchdConfigRequest,
    LaunchdConfigResult,
    LaunchdListRequest,
    LaunchdStatusRequest,
)


def settings(**kwargs):
    options = dict(
        operation_mode="personal", macos_launchd_read_enabled=True,
        macos_launchd_list_enabled=True, macos_launchd_config_enabled=True,
    )
    options.update(kwargs)
    return Settings(_env_file=None, **options)


def request(**kwargs):
    options = dict(request_id="r", label="com.example.fixture", domain="gui")
    options.update(kwargs)
    return LaunchdConfigRequest(**options)


@pytest.mark.asyncio
async def test_agent_config_policy_and_projection(monkeypatch):
    adapter = adapter_for("Darwin", "posix")
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities, "native_adapter", lambda: adapter)
    monkeypatch.setattr(capabilities.os, "access", lambda *_: True)
    calls = []

    def configuration(label, domain, *, timeout):
        calls.append((label, domain, timeout))
        return LaunchdConfiguration(label, domain, "launch_agent", True, None, True, None)

    monkeypatch.setattr(system_ops, "query_launchd_configuration", configuration)
    for disabled in (
        settings(operation_mode="hardened"), settings(macos_launchd_read_enabled=False),
        settings(macos_launchd_config_enabled=False),
    ):
        assert "service.config_macos_launchd" not in capabilities.detect_capabilities(
            disabled, [],
        )
        result = await system_ops.launchd_service_config(request(), disabled)
        assert result.rejected and result.error == "disabled"
    assert not calls
    assert "service.config_macos_launchd" in capabilities.detect_capabilities(settings(), [])
    result = await system_ops.launchd_service_config(request(), settings())
    assert not result.rejected and result.service_type == "launch_agent"
    assert result.run_at_load is True and result.keep_alive is None
    assert result.binary_configured is True and result.arguments_configured is None
    assert calls[0][:2] == ("com.example.fixture", "gui")
    assert 0.1 <= calls[0][2] <= 10 + 1e-9
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Linux", "posix"))
    assert (await system_ops.launchd_service_config(request(), settings())).rejected
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_config_timeout_blocks_other_launchd_queries(monkeypatch):
    monkeypatch.setattr(system_ops, "native_adapter", lambda: adapter_for("Darwin", "posix"))
    entered, release = Event(), Event()

    def configuration(label, domain, **kwargs):
        entered.set()
        release.wait(5)
        return LaunchdConfiguration(label, domain, "unknown", None, None, None, None)

    monkeypatch.setattr(system_ops, "query_launchd_configuration", configuration)
    task = asyncio.create_task(system_ops.launchd_service_config(
        request(), settings(exec_timeout_s=0.25),
    ))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        result = await task
        assert result.rejected and result.error == "timed_out"
        status = await system_ops.launchd_service_status(
            LaunchdStatusRequest(request_id="s", label="fixture"), settings(),
        )
        listing = await system_ops.list_launchd_services(
            LaunchdListRequest(request_id="l"), settings(),
        )
        assert status.rejected and status.error == "busy"
        assert listing.rejected and listing.error == "busy"
    finally:
        release.set()
        async with asyncio.timeout(3):
            while system_ops._LAUNCHD_QUERY_LOCK.locked():
                await asyncio.sleep(0.01)
        await task


@pytest.mark.parametrize("invalid", [
    {"service_type": "private/path"},
    {"keep_alive": False},
    {"run_at_load": False},
    {"error": "private native error"},
    {"rejected": True, "error": "disabled", "binary_configured": True},
    {"rejected": True, "error": None},
])
def test_config_result_rejects_unverified_claims(invalid):
    with pytest.raises(ValidationError):
        LaunchdConfigResult(request_id="r", label="fixture", **invalid)


@pytest.mark.asyncio
async def test_gateway_config_policy_identity_and_audit(monkeypatch):
    identifier = "launchd-config-ci"
    sent, audits = [], []
    wrong_label = False

    class Socket:
        async def send_text(self, raw):
            payload = json.loads(raw)
            sent.append(payload)
            reply = LaunchdConfigResult(
                request_id=payload["request_id"],
                label="other" if wrong_label else payload["label"],
                domain=payload["domain"], service_type="launch_daemon",
                keep_alive=True, binary_configured=True,
            )
            connection.pending[payload["request_id"]].set_result(reply)

    connection = gateway.AgentConnection(
        websocket=Socket(), platform="macOS-15.0-arm64",  # type: ignore[arg-type]
    )
    gateway.connections[identifier] = connection
    monkeypatch.setattr(gateway, "audit", lambda *a, **kw: audits.append((a, kw)))
    body = LaunchdConfigBody(label="com.example.fixture")
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_config(
                identifier, body, settings(macos_launchd_config_enabled=False),
            )
        assert exc.value.status_code == 403
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_config(identifier, body, settings())
        assert exc.value.status_code == 409
        connection.capabilities = ["service.config_macos_launchd"]
        connection.platform = "Windows-11"
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_config(identifier, body, settings())
        assert exc.value.status_code == 409 and not sent
        connection.platform = "Darwin-24.0.0"
        result = await gateway.get_launchd_service_config(identifier, body, settings())
        assert result.keep_alive is True and result.run_at_load is None
        assert set(sent[0]) == {"type", "request_id", "label", "domain"}
        assert audits == [(("launchd_config_read",), {
            "agent_id": identifier, "domain": "system", "rejected": False,
        })]
        wrong_label = True
        with pytest.raises(HTTPException) as exc:
            await gateway.get_launchd_service_config(identifier, body, settings())
        assert exc.value.status_code == 502 and not connection.pending
    finally:
        gateway.connections.pop(identifier, None)


@pytest.mark.skipif(sys.platform != "darwin", reason="native macOS launchctl")
@pytest.mark.asyncio
async def test_real_agent_configuration():
    result = await system_ops.launchd_service_config(
        request(label="com.apple.logd", domain="system"), settings(),
    )
    assert not result.rejected and result.service_type == "launch_daemon", result
    assert result.binary_configured is True
