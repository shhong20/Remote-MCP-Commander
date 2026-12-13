import asyncio
import os

import pytest

from remote_mcp_commander.agent.capabilities import detect_capabilities
from remote_mcp_commander.agent.executor import execute_argv
from remote_mcp_commander.agent.native_commands import WINDOWS_STDIN_PROFILE, native_launch_args
from remote_mcp_commander.agent.session_ops import CommandSessionManager
from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import validate_generic_argv

PROFILE = WINDOWS_STDIN_PROFILE


def test_stdin_profile_explicit_opt_in_and_fixed_arguments() -> None:
    assert validate_generic_argv([PROFILE], mode="personal")
    assert validate_generic_argv([PROFILE], mode="hardened", personal_allowlist={PROFILE})
    assert validate_generic_argv([PROFILE], mode="personal", personal_allowlist={PROFILE}) is None
    assert validate_generic_argv(
        [PROFILE, "-Command", "Get-Process"], mode="personal", personal_allowlist={PROFILE},
    )
    with pytest.raises(ValueError):
        native_launch_args([PROFILE, "extra"])


@pytest.mark.skipif(os.name != "nt", reason="native Windows session input")
@pytest.mark.asyncio
async def test_opt_in_stdin_session_round_trip() -> None:
    enabled = Settings(_env_file=None, operation_mode="personal", allowed_executables=PROFILE)
    default = Settings(_env_file=None, operation_mode="personal")
    assert "command.stdin" in detect_capabilities(enabled, [])
    assert "command.stdin" not in detect_capabilities(default, [])
    one_shot = await execute_argv(
        "one-shot", [PROFILE], allowlist={PROFILE}, timeout_s=5,
        max_output_bytes=1024, policy_mode="personal",
    )
    assert one_shot.rejected
    manager = CommandSessionManager(
        allowlist={PROFILE, "hostname"}, timeout_s=30, max_output_bytes=4096,
        policy_mode="personal",
    )
    sid = "f" * 32
    try:
        started = await manager.start("start", sid, [PROFILE])
        assert not started.rejected, started.error
        text = "hello 한글\n"
        result = await manager.write_input("input", sid, text)
        assert not result.rejected, result.error
        assert result.accepted_bytes == len(text.encode("utf-8"))
        assert result.delivery_status == "complete"
        assert result.requested_bytes == result.accepted_bytes
        # Test a second request and ensure input is treated purely as text.
        literal = "Get-Process; exit\n"
        result = await manager.write_input("literal", sid, literal)
        assert not result.rejected, result.error
        assert result.accepted_bytes == len(literal.encode("utf-8"))
        assert (await manager.close_stdin("close", sid)).closed
        async with asyncio.timeout(20):
            while (status := await manager.status("status", sid)).state == "running":
                await asyncio.sleep(0.05)
        assert status.returncode == 0, status.error or status.stderr
        assert status.stdout == text + literal
        assert (await manager.write_input("late", sid, "x")).rejected
        other = "a" * 32
        assert not (await manager.start("other", other, ["hostname"])).rejected
        assert (await manager.write_input("denied", other, "x")).rejected
    finally:
        await manager.cancel_all()
