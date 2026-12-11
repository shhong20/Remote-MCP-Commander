import httpx
import pytest

from remote_mcp_commander.agent import accelerator_collectors as collectors
from remote_mcp_commander.config import Settings
from remote_mcp_commander.protocol import CommandResult


@pytest.mark.asyncio
async def test_ollama_only_fixed_read_only_paths():
    requests = []

    def handler(request):
        requests.append(request)
        payload = {"version": "0.12.3"} if request.url.path == "/api/version" else {
            "models": [{"name": "fixture:1b", "size": 100, "size_vram": 50}],
        }
        return httpx.Response(200, json=payload)

    result = await collectors.collect_ollama_status(
        Settings(operation_mode="personal", ollama_status_enabled=True),
        transport=httpx.MockTransport(handler),
    )
    assert result.state == "complete"
    assert {r.url.path for r in requests} == {"/api/version", "/api/tags", "/api/ps"}
    assert all(r.method == "GET" and r.url.host == "127.0.0.1" for r in requests)


@pytest.mark.asyncio
async def test_ollama_does_not_follow_redirects():
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(302, headers={"Location": "http://example.invalid/"})

    result = await collectors.collect_ollama_status(
        Settings(operation_mode="personal", ollama_status_enabled=True),
        transport=httpx.MockTransport(handler),
    )
    assert result.state == "unavailable"
    assert len(requests) == 3


@pytest.mark.asyncio
async def test_disabled_collectors_make_no_requests(monkeypatch):
    async def forbidden(*args, **kwargs):
        pytest.fail("disabled collector attempted execution")

    monkeypatch.setattr(collectors, "execute_argv", forbidden)

    def handler(request):
        pytest.fail("disabled collector attempted HTTP")

    for settings in (Settings(), Settings(
        operation_mode="hardened", ollama_status_enabled=True, nvidia_status_enabled=True,
    )):
        assert await collectors.collect_nvidia_status(settings) is None
        assert await collectors.collect_ollama_status(
            settings, transport=httpx.MockTransport(handler),
        ) is None


@pytest.mark.asyncio
async def test_nvidia_fixed_queries_pass_through_executor(monkeypatch):
    requests = []

    async def execute(request_id, argv, **kwargs):
        requests.append((tuple(argv), kwargs))
        value = "0,GPU-abcd,8192,2048,6144" if tuple(argv) == collectors.GPU_QUERY else (
            "GPU-abcd,123,1024"
        )
        return CommandResult(request_id=request_id, returncode=0, stdout=value)

    monkeypatch.setattr(collectors, "execute_argv", execute)
    result = await collectors.collect_nvidia_status(
        Settings(operation_mode="personal", nvidia_status_enabled=True)
    )
    assert result.state == "complete"
    assert {q for q, _ in requests} == {collectors.GPU_QUERY, collectors.PROCESS_QUERY}
    assert all("nvidia-smi" in kw["allowlist"] for _, kw in requests)
    assert result.processes[0].memory_used_mib == 1024
