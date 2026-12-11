"""Bounded foreground compatibility check for an explicit loopback test Gateway."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.parse import urlsplit

import websockets

from remote_mcp_commander.agent.diagnostics import system_health
from remote_mcp_commander.agent.main import agent_hello
from remote_mcp_commander.native_agent_handshake import connect_native
from remote_mcp_commander.native_agent_launch import load_native_agent_settings
from remote_mcp_commander.protocol import PingRequest, PingResult, SystemHealthRequest


async def run_foreground_check(config: Path) -> dict:
    """Exercise the real Agent message models and diagnostics in a bounded session.

    This is a compatibility check, not a production launch or service install.
    Require a distinct fixture identity and literal loopback WSS address.
    Never start command, file, process, PTY or service dispatchers.
    Exit after one Ping and one read-only health request, in either order.
    """
    failure = {"ok": False, "foreground_verified": False, "activated": False}
    try:
        settings = load_native_agent_settings(config)
        parsed = urlsplit(settings.gateway_ws)
        if (
            parsed.hostname not in {"127.0.0.1", "::1"}
            or not settings.agent_id.startswith("native-ci-")
        ):
            return failure
        token = settings.load_agent_token()
        completed = set()
        async with asyncio.timeout(30):
            async with connect_native(settings, token) as connection:
                await connection.send(agent_hello(
                    settings, ["device.ping", "diagnostics.system_health"],
                ).model_dump_json())
                while len(completed) < 2:
                    payload = json.loads(await connection.recv())
                    kind = payload.get("type") if isinstance(payload, dict) else None
                    if kind not in {"ping_request", "system_health_request"} or kind in completed:
                        await connection.close(code=1008, reason="foreground check scope exceeded")
                        return failure
                    if kind == "ping_request":
                        request = PingRequest.model_validate(payload)
                        result = PingResult(request_id=request.request_id)
                    else:
                        request = SystemHealthRequest.model_validate(payload)
                        result = await system_health(request.request_id)
                    await connection.send(result.model_dump_json())
                    completed.add(kind)
        return {"ok": True, "foreground_verified": True, "activated": False}
    except (OSError, ValueError, TimeoutError, websockets.WebSocketException):
        return failure
