from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

from remote_mcp_commander.agent.native_commands import (
    WINDOWS_POWERSHELL_PROFILE,
    WINDOWS_STDIN_PROFILE,
    is_windows,
    resolve_windows_command,
    validate_powershell_profile,
)
from remote_mcp_commander.agent.windows_devtools import VERSION_PROFILES, resolve_registered_tool

SAFE_GENERIC_EXECUTABLES = frozenset({"echo", "hostname", "uptime", "whoami"})
NO_ARGUMENT_EXECUTABLES = frozenset({"hostname", "uptime", "whoami"})
PERSONAL_GENERIC_EXECUTABLES = frozenset(
    {
        "awk",
        "basename",
        "bash",
        "bzip2",
        "cat",
        "chmod",
        "cmake",
        "cp",
        "curl",
        "cut",
        "date",
        "df",
        "diff",
        "dirname",
        "docker",
        "docker-compose",
        "du",
        "echo",
        "env",
        "ffmpeg",
        "ffprobe",
        "file",
        "find",
        "free",
        "g++",
        "gcc",
        "git",
        "git-lfs",
        "gh",
        "grep",
        "gunzip",
        "gzip",
        "pigz",
        "head",
        "hostname",
        "id",
        "java",
        "journalctl",
        "jq",
        "ln",
        "ls",
        "lsof",
        "make",
        "md5sum",
        "mkdir",
        "mv",
        "node",
        "npm",
        "npx",
        "nvidia-smi",
        "openssl",
        "patch",
        "pip",
        "pip3",
        "pnpm",
        "printenv",
        "ps",
        "psql",
        "pwd",
        "pytest",
        "python",
        "python3",
        "readlink",
        "realpath",
        "rg",
        "rm",
        "rmdir",
        "rclone",
        "rsync",
        "scp",
        "screen",
        "sed",
        "sh",
        "sha1sum",
        "sha256sum",
        "sleep",
        "sort",
        "sqlite3",
        "ss",
        "ssh",
        "stat",
        "systemctl",
        "tail",
        "tar",
        "tee",
        "timeout",
        "tmux",
        "touch",
        "tr",
        "tree",
        "uname",
        "uniq",
        "unzip",
        "uptime",
        "watch",
        "wc",
        "wget",
        "which",
        "whoami",
        "xargs",
        "xz",
        "zstd",
        "unzstd",
        "pzstd",
        "yarn",
        "zip",
    }
)
PERSONAL_PTY_EXECUTABLES = frozenset({"bash", "sh", "python", "python3", "node"})
TRUSTED_GENERIC_EXEC_PATH = "/usr/bin:/bin"
PTY_EXECUTABLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$")


def generic_executables_for_mode(mode: str) -> frozenset[str]:
    return PERSONAL_GENERIC_EXECUTABLES if mode == "personal" else SAFE_GENERIC_EXECUTABLES


def validate_generic_argv(
    argv: list[str],
    *,
    mode: str = "hardened",
    personal_allowlist: set[str] | frozenset[str] | None = None,
) -> str | None:
    if not argv:
        return "empty argv"
    executable = Path(argv[0]).name
    if argv[0] != executable or "/" in argv[0] or "\\" in argv[0]:
        return "generic executable must be a bare name"
    if any("\x00" in argument for argument in argv):
        return "generic arguments must not contain NUL bytes"
    allowed = generic_executables_for_mode(mode)
    if mode == "personal" and personal_allowlist is not None:
        allowed = allowed.union(personal_allowlist)
    if executable not in allowed:
        if mode == "hardened":
            return f"executable has no safe generic profile: {executable}"
        return f"executable has no personal generic profile: {executable}"
    if executable in VERSION_PROFILES and len(argv) != 1:
        return "Windows version profiles take no arguments"
    if executable == WINDOWS_STDIN_PROFILE and len(argv) != 1:
        return "windows-stdin-echo takes no arguments"
    if executable == WINDOWS_POWERSHELL_PROFILE:
        return validate_powershell_profile(argv)
    if mode == "hardened" and executable in NO_ARGUMENT_EXECUTABLES and len(argv) != 1:
        return f"arguments are not permitted for generic {executable}"
    return None


def validate_pty_argv(argv: list[str]) -> str | None:
    if not argv:
        return "argv must not be empty"
    executable = argv[0]
    if PTY_EXECUTABLE_RE.fullmatch(executable) is None or Path(executable).name != executable:
        return "PTY executable must be a bare executable name"
    if any("\x00" in argument for argument in argv):
        return "PTY arguments must not contain NUL bytes"
    return None


def pty_approval_target(
    argv: list[str],
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> str:
    if cwd is None and not env:
        payload: object = argv
    else:
        structured: dict[str, object] = {"argv": argv}
        if cwd is not None:
            structured["cwd"] = cwd
        if env:
            structured["env"] = env
        payload = structured
    canonical = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return f"argv-sha256:{hashlib.sha256(canonical.encode()).hexdigest()}"


def resolve_generic_executable(
    executable: str, *, search_path: str = TRUSTED_GENERIC_EXEC_PATH,
    windows_tool_registry_json: str = "{}",
) -> str | None:
    if executable != Path(executable).name or "/" in executable or "\\" in executable:
        return None
    if executable in VERSION_PROFILES:
        if not is_windows():
            return None
        return resolve_registered_tool(executable, windows_tool_registry_json)
    if is_windows():
        return resolve_windows_command(executable)
    if executable in {WINDOWS_POWERSHELL_PROFILE, WINDOWS_STDIN_PROFILE}:
        return None
    return shutil.which(executable, path=search_path)
