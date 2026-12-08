import asyncio
import os
import re
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from remote_mcp_commander.agent import executor, native_commands
from remote_mcp_commander.agent.capabilities import discover_commands
from remote_mcp_commander.agent.session_ops import CommandSessionManager
from remote_mcp_commander.agent.windows_job_async import NativeJobResult
from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import resolve_generic_executable, validate_generic_argv

PROFILE = "windows-powershell"


@pytest.mark.parametrize("query", ["engine-version", "os-bitness"])
def test_profile_requires_explicit_personal_allowlist(query: str) -> None:
    argv = [PROFILE, query]
    assert validate_generic_argv(argv, mode="hardened", personal_allowlist={PROFILE})
    assert validate_generic_argv(argv, mode="personal")
    assert validate_generic_argv(argv, mode="personal", personal_allowlist={PROFILE}) is None


@pytest.mark.parametrize("args", [
    [], ["-Command", "Get-Process"], ["engine-version", "extra"],
    ["engine-version; Get-Process"], ["-EncodedCommand", "AAAA"],
    ["ENGINE-VERSION"], ["os-bitness\n"],
])
def test_profile_rejects_unrecognized_arguments(args: list[str]) -> None:
    assert validate_generic_argv(
        [PROFILE, *args], mode="personal", personal_allowlist={PROFILE}
    )
    with pytest.raises(ValueError):
        native_commands.native_launch_args([PROFILE, *args])


def test_profile_is_not_resolved_on_non_windows(monkeypatch, tmp_path: Path) -> None:
    from remote_mcp_commander import policy

    monkeypatch.setattr(policy, "is_windows", lambda: False)
    (tmp_path / PROFILE).write_text("fake", encoding="utf-8")
    assert resolve_generic_executable(PROFILE, search_path=str(tmp_path)) is None


@pytest.mark.asyncio
async def test_executor_passes_only_fixed_powershell_arguments(monkeypatch) -> None:
    monkeypatch.setattr(executor, "is_windows", lambda: True)
    monkeypatch.setattr(native_commands, "is_windows", lambda: True)
    monkeypatch.setattr(
        executor, "resolve_generic_executable", lambda *a, **kw: "powershell.exe"
    )
    capture = AsyncMock(return_value=NativeJobResult(0, b"True", b"", False, False, False))
    monkeypatch.setattr(executor, "run_job_capture", capture)
    result = await executor.execute_argv(
        "profile", [PROFILE, "os-bitness"], allowlist={PROFILE},
        timeout_s=10, max_output_bytes=1024, policy_mode="personal",
    )
    assert not result.rejected and result.stdout == "True"
    capture.assert_awaited_once_with(
        Path("powershell.exe"),
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
         "[Console]::WriteLine([System.Environment]::Is64BitOperatingSystem)"],
        timeout_s=10, max_output_bytes=1024,
    )


@pytest.mark.skipif(os.name != "nt", reason="Windows built-in PowerShell")
@pytest.mark.asyncio
async def test_native_powershell_profiles(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "powershell.exe").write_bytes(b"fake")
    monkeypatch.setenv("PATH", str(tmp_path))
    path = resolve_generic_executable(PROFILE, search_path=str(tmp_path))
    assert path is not None
    expected = (
        native_commands.windows_directory(system=True).resolve()
        / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    )
    assert Path(path) == expected
    default = Settings(_env_file=None, operation_mode="personal")
    enabled = Settings(_env_file=None, operation_mode="personal", allowed_executables=PROFILE)
    assert PROFILE not in discover_commands(default, "default").generic_available
    assert PROFILE in discover_commands(enabled, "enabled").generic_available
    result = await executor.execute_argv(
        "version", [PROFILE, "engine-version"], allowlist={PROFILE},
        timeout_s=15, max_output_bytes=1024, policy_mode="personal",
    )
    assert result.returncode == 0 and not result.rejected, result.error or result.stderr
    assert re.fullmatch(r"\d+(?:\.\d+){1,3}", result.stdout.strip())
    sessions = CommandSessionManager(
        allowlist={PROFILE}, timeout_s=15, max_output_bytes=1024, policy_mode="personal",
    )
    sid = "e" * 32
    try:
        started = await sessions.start("start", sid, [PROFILE, "os-bitness"])
        assert not started.rejected, started.error
        async with asyncio.timeout(20):
            while (status := await sessions.status("status", sid)).state == "running":
                await asyncio.sleep(0.05)
        assert status.returncode == 0, status.error or status.stderr
        assert status.stdout.strip() in {"True", "False"}
    finally:
        await sessions.cancel_all()
