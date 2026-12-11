"""In-process ASGI/WebSocket protocol integration; no listening sockets."""
import asyncio
import json
import os

import httpx
import pytest
from mcp import Client

from remote_mcp_commander.agent import main as agent
from remote_mcp_commander.agent.accelerator_reports import parse_nvidia_status, parse_ollama_status
from remote_mcp_commander.agent.capabilities import detect_capabilities
from remote_mcp_commander.agent.file_ops import allowed_roots
from remote_mcp_commander.agent.filesystem_ops import list_file_roots
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.gateway.client import GatewayClient
from remote_mcp_commander.mcp_server import build_mcp
from remote_mcp_commander.protocol import (
    AcceleratorStatusResult,
    FileRootListRequest,
    ProfileReadinessResult,
    RuntimeConfigResult,
)


@pytest.mark.asyncio
async def test_diagnostic_protocol_round_trip(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    (root / "conda-meta").mkdir()
    (root / "conda-meta" / "python-3.12.12-test.json").touch()
    profile = root / 'profile'
    (profile / 'bin').mkdir(parents=True, mode=0o700)
    profile.chmod(0o700)
    binary = profile / 'bin/python'
    binary.write_bytes(b'inert fixture')
    binary.chmod(0o700)
    settings = Settings(
        _env_file=None,
        agent_id="diagnostics-fixture",
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
        operation_mode="personal",
        allowed_roots_json=json.dumps([str(root)]),
        development_environment_roots_json=json.dumps([str(root)]),
        development_profile_readiness_enabled=True,
        development_execution_profiles_json=json.dumps({
            'research': {'prefix': str(profile), 'tools': ['python']},
        }),
        development_execution_gateway_profiles_json=json.dumps({
            'diagnostics-fixture': {'research': ['python']},
        }),
        ollama_status_enabled=True,
        nvidia_status_enabled=True,
        accelerator_status_agent_ids_json='["diagnostics-fixture"]',
        registry_path=str(root / "registry.json"),
        mcp_transport="stdio",
    )
    roots = allowed_roots(settings.allowed_roots)
    events = []
    monkeypatch.setattr(gateway, "audit", lambda event, **kw: events.append(event))
    monkeypatch.setattr(gateway, "audit_required", lambda event, **kw: events.append(event))
    dependency = gateway.get_settings
    monkeypatch.setitem(gateway.app.dependency_overrides, dependency, lambda: settings)
    monkeypatch.setattr(gateway, "get_settings", lambda: settings)

    async def ollama(s):
        assert s.ollama_status_enabled
        return parse_ollama_status(
            {"version": "0.40.11"}, {"models": [{"name": "fixture:1b"}]}, {"models": []},
        )

    async def nvidia(s):
        assert s.nvidia_status_enabled
        return parse_nvidia_status(
            "0,GPU-abcd,8192,2048,6144", "GPU-abcd,123,1024",
        )

    monkeypatch.setattr(agent, "collect_ollama_status", ollama)
    monkeypatch.setattr(agent, "collect_nvidia_status", nvidia)
    inbound = asyncio.Queue()
    outbound = asyncio.Queue()
    path = "/ws/agent/diagnostics-fixture"
    scope = {
        "type": "websocket", "asgi": {"version": "3.0"},
        "scheme": "ws", "path": path, "raw_path": path.encode(),
        "root_path": "", "query_string": b"", "subprotocols": [],
        "headers": [(b"authorization", b"Bearer agent-placeholder-value")],
        "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 8765),
    }
    task = asyncio.create_task(gateway.app(scope, inbound.get, outbound.put))
    peer = None
    try:
        await inbound.put({"type": "websocket.connect"})
        accepted = await asyncio.wait_for(outbound.get(), 5)
        assert accepted["type"] == "websocket.accept"
        caps = detect_capabilities(settings, roots)
        hello = agent.agent_hello(settings, [
            c for c in caps if c in {
                "command.discovery", "diagnostics.ollama_status", "diagnostics.nvidia_status",
                "diagnostics.profile_readiness",
            }
        ])
        await inbound.put({"type": "websocket.receive", "text": hello.model_dump_json()})

        async def dispatch():
            while True:
                message = await outbound.get()
                payload = json.loads(message["text"])
                result = await agent.handle_runtime_diagnostic(payload, settings)
                if payload["type"] == "file_root_list_request":
                    request = FileRootListRequest.model_validate(payload)
                    result = await list_file_roots(request.request_id, roots)
                assert result is not None
                await inbound.put({"type": "websocket.receive", "text": result.model_dump_json()})

        peer = asyncio.create_task(dispatch())
        for _ in range(100):
            if settings.agent_id in gateway.connections:
                break
            await asyncio.sleep(0.01)
        assert settings.agent_id in gateway.connections

        original_init = GatewayClient.__init__

        def client_init(self, config, **kw):
            original_init(self, config, transport=httpx.ASGITransport(app=gateway.app))

        monkeypatch.setattr(GatewayClient, "__init__", client_init)
        async with Client(build_mcp(settings)) as client:
            response = await client.call_tool("accelerator_status", {"agent_id": settings.agent_id})
            assert not response.is_error
            report = AcceleratorStatusResult.model_validate(response.structured_content)
            assert report.ollama.server_version == "0.40.11"
            assert report.nvidia.processes[0].memory_used_mib == 1024
            response = await client.call_tool("get_runtime_config", {"agent_id": settings.agent_id})
            assert not response.is_error
            config = RuntimeConfigResult.model_validate(response.structured_content)
            if os.name == "posix":
                assert config.development_inventory.environments[0].python_metadata_versions == [
                    "3.12.12"
                ]
            assert config.generic_diagnostics["ollama"] == "not_registered"
            tools = await client.list_tools()
            assert "profile_readiness" in {tool.name for tool in tools.tools}
            response = await client.call_tool("profile_readiness", {
                "agent_id": settings.agent_id, "profile_id": "research", "tool": "python",
            })
            if os.name == "posix" and hasattr(os, "O_PATH"):
                assert not response.is_error
                report = ProfileReadinessResult.model_validate(response.structured_content)
                assert report.state == "metadata_ready"
                assert report.agent_id == settings.agent_id
                assert report.profile_id == "research"
                assert report.tool == "python"
                assert report.python_lookup in {"mismatch", "unresolved"}
            else:
                assert response.is_error
            response = await client.call_tool("profile_readiness", {
                "agent_id": settings.agent_id, "profile_id": "unregistered", "tool": "python",
            })
            assert response.is_error


        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway.app), base_url="http://fixture",
        ) as client:
            response = await client.post(
                "/api/v1/agents/diagnostics-fixture/diagnostics/accelerators",
            )
            assert response.status_code == 401
            url = "/api/v1/agents/diagnostics-fixture/diagnostics/profile-readiness"
            body = {"profile_id": "research", "tool": "python"}
            headers = {"Authorization": "Bearer control-placeholder-value"}
            assert (await client.post(url, json=body)).status_code == 401
            if os.name == "posix" and hasattr(os, "O_PATH"):
                response = await client.post(url, json=body, headers=headers)
                assert response.status_code == 200
                report = ProfileReadinessResult.model_validate(response.json())
                assert report.state == "metadata_ready"
                assert len(report.snapshot_sha256) == 64
                assert "profile_readiness_checked" in events
            settings.development_profile_readiness_enabled = False
            assert (await client.post(url, json=body, headers=headers)).status_code == 403
        assert "accelerator_status" in events
        assert gateway.connections[settings.agent_id].pending == {}
    finally:
        if peer is not None:
            peer.cancel()
            await asyncio.gather(peer, return_exceptions=True)
        await inbound.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task, 5)
    assert settings.agent_id not in gateway.connections
