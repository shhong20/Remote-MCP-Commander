import json

import httpx
import pytest
from fastapi import HTTPException

from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.gateway.client import GatewayClient
from remote_mcp_commander.protocol import AcceleratorStatusResult


class FakeSocket:
    def __init__(self):
        self.requests = []

    async def send_text(self, raw):
        payload = json.loads(raw)
        self.requests.append(payload)
        gateway.connections["fixture"].pending[payload["request_id"]].set_result(
            AcceleratorStatusResult(request_id=payload["request_id"])
        )


@pytest.fixture
def socket(monkeypatch):
    ws = FakeSocket()
    connection = gateway.AgentConnection(websocket=ws)
    connection.capabilities = ["diagnostics.ollama_status", "diagnostics.nvidia_status"]
    monkeypatch.setitem(gateway.connections, "fixture", connection)
    monkeypatch.setattr(gateway, "audit", lambda *a, **kw: None)
    return ws


@pytest.mark.asyncio
async def test_status_disabled_by_default(socket):
    with pytest.raises(HTTPException) as exc:
        await gateway.get_accelerator_status("fixture", Settings())
    assert exc.value.status_code == 403
    assert socket.requests == []


@pytest.mark.asyncio
async def test_status_requires_explicit_agent_allowlist(socket):
    with pytest.raises(HTTPException) as exc:
        await gateway.get_accelerator_status("fixture", Settings(
            operation_mode="personal", ollama_status_enabled=True,
            accelerator_status_agent_ids_json='["another"]',
        ))
    assert exc.value.status_code == 403
    assert socket.requests == []


@pytest.mark.asyncio
async def test_status_respects_existing_gpu_command_policy(socket):
    with pytest.raises(HTTPException) as exc:
        await gateway.get_accelerator_status("fixture", Settings(
            operation_mode="personal", nvidia_status_enabled=True,
            accelerator_status_agent_ids_json='["fixture"]',
            agent_policies_json='{"fixture":["echo"]}',
        ))
    assert exc.value.status_code == 403
    assert socket.requests == []


@pytest.mark.asyncio
async def test_status_authorized_subset(socket):
    await gateway.get_accelerator_status("fixture", Settings(
        operation_mode="personal", ollama_status_enabled=True,
        accelerator_status_agent_ids_json='["fixture"]',
    ))
    assert len(socket.requests) == 1
    assert socket.requests[0]["include_ollama"] is True
    assert socket.requests[0]["include_nvidia"] is False
    assert gateway.connections["fixture"].pending == {}


@pytest.mark.asyncio
async def test_status_gateway_client_route():
    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/v1/agents/fixture/diagnostics/accelerators"
        return httpx.Response(200, json={"request_id": "fixture"})
    client = GatewayClient(Settings(), transport=httpx.MockTransport(handler))
    result = await client.accelerator_status("fixture")
    assert result.request_id == "fixture"
