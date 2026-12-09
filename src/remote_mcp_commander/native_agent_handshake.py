"""Bounded native Agent handshake diagnostic; no remote operation dispatch."""
from __future__ import annotations

import asyncio
import json
import platform
import socket
import ssl
from pathlib import Path

import certifi
import websockets

from remote_mcp_commander import __version__
from remote_mcp_commander.config import Settings
from remote_mcp_commander.native_agent_launch import load_native_agent_settings
from remote_mcp_commander.protocol import (
    PROTOCOL_MAX_SUPPORTED,
    PROTOCOL_MIN_SUPPORTED,
    AgentHello,
    PingRequest,
    PingResult,
)


class DirectWebSocket(websockets.connect):
    """Reject all HTTP redirects before a credential can reach another endpoint."""

    def process_redirect(self, exc: Exception) -> Exception:
        return exc


def connect_native(settings: Settings, token: str):
    settings.validate_agent_security(token)
    context = ssl.create_default_context(cafile=certifi.where())
    return DirectWebSocket(
        settings.gateway_ws, additional_headers={"Authorization": f"Bearer {token}"},
        proxy=None, ssl=context, open_timeout=5, close_timeout=2, max_size=65536,
    )


async def check_native_agent_handshake(config: Path) -> dict:
    """Explicit local diagnostic API, not an autostart or CLI activation command.

    Validate protected settings and authenticate to the configured WSS endpoint.
    Advertise no operational capabilities; accept one PingRequest only.
    No reconnect, command dispatcher, file access or service mutation.
    Use a packaged CA bundle instead of ambient proxy/CA configuration.
    The operator must use a distinct diagnostic Agent ID to avoid replacing
    an existing connection with the same identity at the Gateway.
    """
    failure = {"ok": False, "handshake_verified": False, "activated": False}
    try:
        settings = load_native_agent_settings(config)
        token = settings.load_agent_token()
        settings.validate_agent_security(token)
        async with asyncio.timeout(15):
            async with connect_native(settings, token) as connection:
                hello = AgentHello(
                    agent_id=settings.agent_id, hostname=socket.gethostname(),
                    platform=platform.platform(), version=__version__,
                    protocol_min=PROTOCOL_MIN_SUPPORTED, protocol_max=PROTOCOL_MAX_SUPPORTED,
                    capabilities=[],
                )
                await connection.send(hello.model_dump_json())
                payload = json.loads(await connection.recv())
                if not isinstance(payload, dict) or payload.get("type") != "ping_request":
                    await connection.close(code=1008, reason="diagnostic accepts ping only")
                    return failure
                request = PingRequest.model_validate(payload)
                await connection.send(PingResult(request_id=request.request_id).model_dump_json())
        return {"ok": True, "handshake_verified": True, "activated": False}
    except (OSError, ValueError, TimeoutError, websockets.WebSocketException):
        return failure
