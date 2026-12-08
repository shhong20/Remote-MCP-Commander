"""Explicit anonymous Gateway health probe; never sends an Agent credential."""
from __future__ import annotations

import json
from urllib.parse import urlsplit

import httpx

from remote_mcp_commander.native_activation import _validate_identity

_MAX_HEALTH = 4096


async def probe_gateway_health(
    agent_id: str, gateway_ws: str, *, transport: httpx.AsyncBaseTransport | None = None,
) -> dict:
    """Verify only the HTTPS health endpoint, not WebSocket authentication."""
    _validate_identity(agent_id, gateway_ws)
    parsed = urlsplit(gateway_ws)
    url = f"https://{parsed.netloc}/healthz"
    try:
        async with httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False,
            timeout=httpx.Timeout(5.0), verify=True,
        ) as client:
            async with client.stream("GET", url, headers={"Accept": "application/json"}) as reply:
                if reply.status_code != 200:
                    raise ValueError("health status rejected")
                data = bytearray()
                async for chunk in reply.aiter_bytes(chunk_size=4096):
                    data.extend(chunk)
                    if len(data) > _MAX_HEALTH:
                        raise ValueError("health response too large")
            if json.loads(data) != {"status": "ok"}:
                raise ValueError("health response mismatch")
    except (httpx.HTTPError, OSError, ValueError):
        return {"ok": False, "gateway_health": False, "agent_authenticated": False}
    return {"ok": True, "gateway_health": True, "agent_authenticated": False}
