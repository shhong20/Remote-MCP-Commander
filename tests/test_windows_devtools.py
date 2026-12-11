import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.agent.capabilities import discover_commands
from remote_mcp_commander.agent.executor import execute_argv
from remote_mcp_commander.agent.native_commands import native_launch_args
from remote_mcp_commander.agent.session_ops import CommandSessionManager
from remote_mcp_commander.agent.windows_devtools import VERSION_PROFILES, parse_registration
from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import resolve_generic_executable, validate_generic_argv

PROFILE = "windows-python-version"


@pytest.mark.parametrize("name", sorted(VERSION_PROFILES))
def test_version_profile_policy(name: str) -> None:
    assert validate_generic_argv([name], mode="personal")
    assert validate_generic_argv([name], mode="hardened", personal_allowlist={name})
    assert validate_generic_argv([name], mode="personal", personal_allowlist={name}) is None
    assert native_launch_args([name]) == list(VERSION_PROFILES[name][1])
    assert validate_generic_argv([name, "--help"], mode="personal", personal_allowlist={name})


@pytest.mark.parametrize("path", [
    "python.exe", r"C:python.exe", r"\\server\share\python.exe",
    r"\\?\C:\Python\python.exe", r"C:\Python\..\python.exe",
    r"C:\Python\python.exe:stream", r"C:\Python\other.exe",
])
def test_invalid_registration_paths(path: str) -> None:
    raw = json.dumps({PROFILE: {"path": path, "sha256": "a" * 64}})
    assert parse_registration(raw, PROFILE) is None


def test_registration_requires_digest_and_exact_fields() -> None:
    valid = {"path": r"C:\Python\python.exe", "sha256": "A" * 64}
    assert parse_registration(json.dumps({PROFILE: valid}), PROFILE) == (
        valid["path"], "a" * 64,
    )
    for item in ({**valid, "sha256": "x"}, {**valid, "args": ["-c", "x"]}):
        assert parse_registration(json.dumps({PROFILE: item}), PROFILE) is None
    assert parse_registration("not JSON", PROFILE) is None


@pytest.mark.skipif(os.name != "nt", reason="Windows installed interpreter")
@pytest.mark.asyncio
async def test_registered_python_version_and_session() -> None:
    executable = Path(sys.executable).resolve(strict=True)
    registry = json.dumps({PROFILE: {
        "path": str(executable),
        "sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
    }})
    settings = Settings(
        _env_file=None, operation_mode="personal", allowed_executables=PROFILE,
        windows_tool_registry_json=registry,
    )
    assert PROFILE in discover_commands(settings, "discovery").generic_available
    assert resolve_generic_executable(PROFILE) is None
    assert resolve_generic_executable(
        PROFILE, windows_tool_registry_json=registry,
    ) == str(executable)
    invalid = json.dumps({PROFILE: {"path": str(executable), "sha256": "0" * 64}})
    assert resolve_generic_executable(PROFILE, windows_tool_registry_json=invalid) is None
    result = await execute_argv(
        "version", [PROFILE], allowlist={PROFILE}, policy_mode="personal",
        timeout_s=10, max_output_bytes=1024, windows_tool_registry_json=registry,
    )
    assert result.returncode == 0 and not result.rejected, result.error or result.stderr
    assert (result.stdout + result.stderr).strip().startswith("Python ")
    manager = CommandSessionManager(
        allowlist={PROFILE}, policy_mode="personal", timeout_s=10, max_output_bytes=1024,
        windows_tool_registry_json=registry,
    )
    sid = "a" * 32
    try:
        started = await manager.start("start", sid, [PROFILE])
        assert not started.rejected, started.error
        async with asyncio.timeout(15):
            while (status := await manager.status("status", sid)).state == "running":
                await asyncio.sleep(0.05)
        assert status.returncode == 0, status.error or status.stderr
        assert (status.stdout + status.stderr).strip().startswith("Python ")
    finally:
        await manager.cancel_all()
