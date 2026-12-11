"""Validate an explicit protected native Agent configuration; never launch the Agent."""
from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from remote_mcp_commander.agent import native_credentials, windows_credentials
from remote_mcp_commander.agent.credential_store import read_token
from remote_mcp_commander.agent.windows_file_handles import _open_handle, _read_prefix
from remote_mcp_commander.config import Settings
from remote_mcp_commander.native_activation import _validate_identity

_MAX_CONFIG = 8192


class NativeAgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: int
    agent_id: str
    gateway_ws: str


class IsolatedAgentSettings(Settings):
    """Use only constructor inputs and defaults; ignore all other sources."""

    @classmethod
    def settings_customise_sources(
        cls, settings_cls, init_settings, env_settings, dotenv_settings, file_secret_settings,
    ):
        return (init_settings,)


def _read_private_config(path: Path) -> bytes:
    if not path.is_absolute() or path.name != "agent.json":
        raise ValueError("explicit absolute agent.json path required")
    if os.name == "nt":
        with windows_credentials._private_parent(path) as (kernel, target, volume, sid, check):
            with _open_handle(kernel, target, directory=False, read_security=True) as handle:
                before = windows_credentials._check_file(kernel, handle, target, volume, sid)
                if not 0 < before.size <= _MAX_CONFIG:
                    raise PermissionError("native configuration size rejected")
                data = _read_prefix(kernel, handle, _MAX_CONFIG + 1)
                after = windows_credentials._check_file(kernel, handle, target, volume, sid)
                check()
                if before != after or len(data) != before.size:
                    raise PermissionError("native configuration changed")
                return data
    with native_credentials._private_parent(path) as (parent, uid):
        fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=parent,
        )
        try:
            def validate(info):
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or not 0 < info.st_size <= _MAX_CONFIG
                ):
                    raise PermissionError("native configuration metadata rejected")

            def identity(info):
                return (
                    info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
                )

            before = os.fstat(fd)
            validate(before)
            with os.fdopen(os.dup(fd), "rb") as stream:
                data = stream.read(_MAX_CONFIG + 1)
            after = os.fstat(fd)
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            validate(after)
            validate(named)
            if identity(before) != identity(after) or identity(after) != identity(named):
                raise PermissionError("native configuration changed")
            if len(data) != before.st_size:
                raise PermissionError("native configuration read incomplete")
            return data
        finally:
            os.close(fd)


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate configuration field")
        result[key] = value
    return result


def load_native_agent_settings(path: Path) -> Settings:
    """Read a narrow schema, using a fixed sibling credential and hardened defaults."""
    config = NativeAgentConfig.model_validate(
        json.loads(_read_private_config(path), object_pairs_hook=_unique_fields),
    )
    if config.schema_version != 1:
        raise ValueError("unsupported native configuration schema")
    _validate_identity(config.agent_id, config.gateway_ws)
    credential = path.parent / "agent-token"
    settings = IsolatedAgentSettings(
        agent_id=config.agent_id,
        gateway_ws=config.gateway_ws,
        native_credential_storage_enabled=True,
        agent_token_file=str(credential),
        operation_mode="hardened",
        allowed_executables="",
        pty_allowed_executables="",
        allowed_roots_json="[]",
    )
    token = read_token(credential)
    settings.validate_agent_security(token)
    return settings


def check_config(path: Path) -> dict:
    try:
        settings = load_native_agent_settings(path)
        return {
            "ok": True, "status": "native_configuration_checked",
            "agent_id": settings.agent_id, "operation_mode": settings.operation_mode,
            "environment_settings_ignored": True, "activated": False,
            "activation_ready": False,
        }
    except (OSError, ValueError, ValidationError):
        return {
            "ok": False, "status": "native_configuration_rejected",
            "activated": False, "activation_ready": False,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-config", type=Path)
    group.add_argument("--foreground-check", type=Path)
    args = parser.parse_args(argv)
    if args.foreground_check is not None:
        import asyncio

        from remote_mcp_commander.native_agent_foreground import run_foreground_check

        result = asyncio.run(run_foreground_check(args.foreground_check))
    else:
        result = check_config(args.check_config)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
