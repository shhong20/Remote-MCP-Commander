import asyncio
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import native_commands
from remote_mcp_commander.agent.capabilities import detect_capabilities, discover_commands
from remote_mcp_commander.agent.executor import execute_argv
from remote_mcp_commander.agent.session_ops import CommandSessionManager
from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import resolve_generic_executable


def test_native_options_do_not_expand_windows_permissions(monkeypatch) -> None:
    monkeypatch.setattr(native_commands, "is_windows", lambda: True)
    assert native_commands.validate_native_options(["hostname"], cwd=None, env=None) is None
    for argv in ([], ["hostname", "arg"], ["cmd"], ["powershell"], ["python"]):
        assert native_commands.validate_native_options(argv, cwd=None, env=None)
    assert native_commands.validate_native_options(["whoami"], cwd="C:/", env=None)
    assert native_commands.validate_native_options(["whoami"], cwd=None, env={"X": "1"})


@pytest.mark.parametrize(
    "argv",
    [
        ["hostname"],
        ["whoami"],
        ["windows-powershell", "engine-version"],
        ["windows-powershell", "os-bitness"],
        ["windows-stdin-echo"],
        *[[name] for name in native_commands.VERSION_PROFILES],
    ],
)
def test_windows_existing_profiles_reject_custom_launch_context(argv, monkeypatch) -> None:
    monkeypatch.setattr(native_commands, "is_windows", lambda: True)
    assert native_commands.validate_native_options(argv, cwd=None, env=None) is None
    for cwd in ("C:/workspace", "C:/Windows/System32", ".", "C:/"):
        assert native_commands.validate_native_options(argv, cwd=cwd, env=None)
    assert native_commands.validate_native_options(argv, cwd=None, env={"X": "1"})


@pytest.mark.asyncio
async def test_native_hostname_one_shot() -> None:
    result = await execute_argv(
        "native-hostname", ["hostname"], allowlist={"hostname"},
        timeout_s=5, max_output_bytes=1024,
    )
    assert not result.rejected, result.error
    assert result.returncode == 0, result.error
    assert result.stdout.strip()


@pytest.mark.asyncio
async def test_native_hostname_session() -> None:
    manager = CommandSessionManager(
        allowlist={"hostname"}, timeout_s=5, max_output_bytes=1024,
    )
    try:
        result = await manager.start("native-start", "a" * 32, ["hostname"])
        assert not result.rejected, result.error
        for _ in range(100):
            result = await manager.status("native-status", "a" * 32)
            if result.state != "running":
                break
            await asyncio.sleep(0.05)
        assert result.returncode == 0, result.error
        assert result.stdout.strip()
    finally:
        await manager.cancel_all()


@pytest.mark.skipif(os.name != "nt", reason="Windows native execution only")
def test_windows_resolver_ignores_path_and_shell_wrappers(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "hostname.exe").write_bytes(b"fake")
    (tmp_path / "echo.cmd").write_text("@echo fake", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    resolved = resolve_generic_executable("hostname", search_path=str(tmp_path))
    assert resolved is not None
    assert Path(resolved).parent == native_commands.windows_directory(system=True).resolve()
    for name in ("hostname.exe", "echo", "cmd", "powershell", "python"):
        assert resolve_generic_executable(name, search_path=str(tmp_path)) is None
    cwd, env = native_commands.windows_launch_context()
    assert cwd == native_commands.windows_directory(system=True)
    assert set(env) == {"SystemRoot", "WINDIR", "PATH"}


@pytest.mark.skipif(os.name != "nt", reason="Windows native execution only")
@pytest.mark.asyncio
async def test_windows_personal_mode_cannot_bypass_native_restrictions(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, operation_mode="personal")
    discovery = discover_commands(settings, "native-discovery")
    assert set(discovery.generic_available) <= {"hostname", "whoami"}
    assert {"hostname", "whoami"} <= set(discovery.generic_available)
    caps = detect_capabilities(settings, [tmp_path])
    assert "command.execute" in caps
    assert "command.env" not in caps and "command.cwd" not in caps
    result = await execute_argv(
        "native-denied", ["hostname", "arg"], allowlist={"hostname"},
        timeout_s=5, max_output_bytes=1024, policy_mode="personal",
    )
    assert result.rejected
    manager = CommandSessionManager(
        allowlist={"hostname"}, timeout_s=5, max_output_bytes=1024, policy_mode="personal",
    )
    rejected = await manager.start("native-denied", "b" * 32, ["hostname"], cwd=str(tmp_path))
    assert rejected.rejected
    assert rejected.error_code == "invalid_execution_context"
    assert rejected.error_detail_code == "native_options_invalid"
