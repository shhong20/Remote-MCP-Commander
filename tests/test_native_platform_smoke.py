import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import diagnostics, system_ops
from remote_mcp_commander.agent.main import run as agent_run
from remote_mcp_commander.config import Settings


def test_agent_imports_on_native_platform() -> None:
    assert callable(agent_run)
    assert Settings(_env_file=None).operation_mode in {"hardened", "personal"}


def test_system_disk_root_is_absolute() -> None:
    root = Path(diagnostics.system_disk_root())
    assert root.is_absolute()
    assert root == Path(root.anchor)


@pytest.mark.skipif(os.name != "nt", reason="Windows volume semantics")
def test_windows_system_volume(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SystemRoot", r"D:\Windows")
    assert diagnostics.system_disk_root() == "D:\\"


@pytest.mark.asyncio
async def test_native_host_health() -> None:
    result = await diagnostics.system_health("native-health")
    assert not result.rejected, result.error
    assert result.disk_total is not None and result.disk_total > 0
    assert result.memory_total is not None and result.memory_total > 0


@pytest.mark.asyncio
async def test_current_process_identity() -> None:
    result = await system_ops.process_info("native-process", os.getpid())
    assert not result.rejected, result.error
    assert result.process is not None
    assert result.process.pid == os.getpid()


def test_signal_lookup_does_not_require_posix_constants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(system_ops.signal_module, "SIGKILL", raising=False)
    assert system_ops.process_signal_value("kill") is None
    assert system_ops.process_signal_value("term") is not None
