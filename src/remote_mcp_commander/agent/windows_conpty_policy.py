"""Fixed Windows terminal profiles, separate from generic command resolution."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.agent.native_commands import (
    WINDOWS_READ_ONLY_COMMANDS,
    resolve_windows_command,
    windows_directory,
)

ECHO_PROFILE = "windows-terminal-echo"
WINDOWS_CONPTY_PROFILES = WINDOWS_READ_ONLY_COMMANDS | {ECHO_PROFILE}
_ECHO_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
    "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); "
    "[Console]::WriteLine('TERMINAL_READY'); "
    "while ($null -ne ($line = [Console]::ReadLine())) { "
    "if ($line -ceq 'exit') { break }; [Console]::WriteLine('ECHO: ' + $line) }"
)


@dataclass(frozen=True)
class ConPtyLaunch:
    profile: str
    executable: Path
    args: tuple[str, ...]
    accepts_input: bool


def validate_windows_conpty_profile(
    argv: list[str], *, cwd: str | None = None, env: dict[str, str] | None = None,
) -> str | None:
    if len(argv) != 1 or argv[0] not in WINDOWS_CONPTY_PROFILES:
        return "Windows terminal requires an argument-free fixed profile"
    if cwd is not None or env:
        return "Windows terminal does not permit custom cwd or environment"
    return None


def _resolve(profile: str) -> Path | None:
    if profile != ECHO_PROFILE:
        path = resolve_windows_command(profile)
        return Path(path) if path is not None else None
    try:
        system = windows_directory(system=True).resolve(strict=True)
        candidate = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        resolved = candidate.resolve(strict=True)
        if resolved == candidate and resolved.is_file():
            return resolved
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def resolve_conpty_profile(
    argv: list[str], *, enabled: bool, personal_mode: bool, allowlist: set[str],
    cwd: str | None = None, env: dict[str, str] | None = None,
) -> ConPtyLaunch:
    if os.name != "nt" or not enabled or not personal_mode:
        raise PermissionError("Windows terminal profiles are disabled")
    error = validate_windows_conpty_profile(argv, cwd=cwd, env=env)
    if error:
        raise PermissionError(error)
    profile = argv[0]
    if profile not in allowlist:
        raise PermissionError("Windows terminal profile is not explicitly allowed")
    executable = _resolve(profile)
    if executable is None:
        raise PermissionError("Windows terminal profile executable unavailable")
    interactive = profile == ECHO_PROFILE
    args = (
        ("-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _ECHO_SCRIPT)
        if interactive else ()
    )
    return ConPtyLaunch(profile, executable, args, interactive)


def available_conpty_profiles(
    *, enabled: bool, personal_mode: bool, allowlist: set[str],
) -> set[str]:
    if os.name != "nt" or not enabled or not personal_mode:
        return set()
    return {
        name for name in WINDOWS_CONPTY_PROFILES.intersection(allowlist)
        if _resolve(name) is not None
    }
