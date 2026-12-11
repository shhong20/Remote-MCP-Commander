"""Opt-in status collection. Fixed read-only queries; no caller-supplied commands."""
from __future__ import annotations

import asyncio
import json

import httpx

from remote_mcp_commander.agent.accelerator_reports import (
    MAX_REPORT_BYTES,
    NvidiaStatus,
    OllamaStatus,
    parse_nvidia_status,
    parse_ollama_status,
)
from remote_mcp_commander.agent.executor import execute_argv
from remote_mcp_commander.config import Settings

OLLAMA_ORIGIN = "http://127.0.0.1:11434"
GPU_QUERY = (
    "nvidia-smi", "--query-gpu=index,uuid,memory.total,memory.used,memory.free",
    "--format=csv,noheader,nounits",
)
PROCESS_QUERY = (
    "nvidia-smi", "--query-compute-apps=gpu_uuid,pid,used_gpu_memory",
    "--format=csv,noheader,nounits",
)


async def _ollama_json(client: httpx.AsyncClient, path: str) -> object:
    try:
        async with asyncio.timeout(3):
            async with client.stream("GET", OLLAMA_ORIGIN + path) as response:
                response.raise_for_status()
                if response.headers.get("content-encoding", "identity") != "identity":
                    return {}
                data = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=4096):
                    if len(data) + len(chunk) > MAX_REPORT_BYTES:
                        return {}
                    data.extend(chunk)
                return json.loads(data)
    except (httpx.HTTPError, TimeoutError):
        return None
    except (ValueError, RecursionError):
        return {}


async def collect_ollama_status(
    settings: Settings, *, transport: httpx.AsyncBaseTransport | None = None,
) -> OllamaStatus | None:
    if not settings.personal_mode or not settings.ollama_status_enabled:
        return None
    async with httpx.AsyncClient(
        transport=transport, trust_env=False, follow_redirects=False, timeout=3,
        headers={"Accept-Encoding": "identity"},
    ) as client:
        version, tags, ps = await asyncio.gather(
            *(_ollama_json(client, path) for path in ("/api/version", "/api/tags", "/api/ps"))
        )
    return parse_ollama_status(version, tags, ps)


async def collect_nvidia_status(settings: Settings) -> NvidiaStatus | None:
    if not settings.personal_mode or not settings.nvidia_status_enabled:
        return None
    if "nvidia-smi" not in settings.executable_allowlist:
        return None

    async def read(query: tuple[str, ...]) -> str | None:
        result = await execute_argv(
            "accelerator-status", list(query), allowlist=settings.executable_allowlist,
            timeout_s=3, max_output_bytes=MAX_REPORT_BYTES,
            exec_search_path=settings.command_search_path, policy_mode=settings.operation_mode,
            child_env=settings.command_environment,
        )
        if result.rejected or result.timed_out or result.returncode != 0:
            return None
        if result.stdout_truncated:
            return "x" * (MAX_REPORT_BYTES + 1)
        return result.stdout

    devices, processes = await asyncio.gather(read(GPU_QUERY), read(PROCESS_QUERY))
    return parse_nvidia_status(devices, processes)
