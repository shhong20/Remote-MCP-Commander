"""Render disabled native autostart definitions for local review only."""
from __future__ import annotations

import hashlib
import os
import plistlib
import re
import subprocess
import sys
from pathlib import PurePosixPath, PureWindowsPath
from xml.etree import ElementTree as ET

from remote_mcp_commander.agent.windows_credential_acl import current_user_sid

_MODULE = "remote_mcp_commander.native_agent_launch"
_TASK_NAME = "RemoteMCPCommander Agent"
_LABEL = "org.remote-mcp-commander.agent"
_UNIT = "remote-mcp-agent.service"
_TASK_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"


def _absolute_path(raw: str, family: str):
    if not raw or len(raw) > 1024 or any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError("invalid preview path")
    if family == "windows":
        path = PureWindowsPath(raw)
        if (
            not re.fullmatch(r"[A-Za-z]:", path.drive)
            or not path.is_absolute()
            or any(
                part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
                or any(char in '<>:"|?*' for char in part)
                or "%" in part
                for part in path.parts[1:]
            )
            or ".." in path.parts
            or raw != str(path)
        ):
            raise ValueError("canonical local Windows path required")
    else:
        path = PurePosixPath(raw)
        if not path.is_absolute() or ".." in path.parts or raw != str(path) or raw.startswith("//"):
            raise ValueError("canonical absolute POSIX path required")
    if path == path.parent:
        raise ValueError("volume root is not a preview directory")
    return path


def _systemd_quote(value: str) -> str:
    # systemd specifier and variable expansion are not shell expansion.
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def _windows_xml(argv: list[str], cwd: str, sid: str) -> str:
    if not re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", sid):
        raise ValueError("exact Windows user SID required")
    # The definition is disabled, scoped to the current interactive user,
    # and contains no password, elevation request or remote registration.
    task = ET.Element("Task", {"version": "1.3", "xmlns": _TASK_NS})
    info = ET.SubElement(task, "RegistrationInfo")
    ET.SubElement(info, "Description").text = "Remote MCP Commander disabled review definition"
    triggers = ET.SubElement(task, "Triggers")
    trigger = ET.SubElement(triggers, "LogonTrigger")
    ET.SubElement(trigger, "Enabled").text = "false"
    ET.SubElement(trigger, "UserId").text = sid
    principals = ET.SubElement(task, "Principals")
    principal = ET.SubElement(principals, "Principal", {"id": "AgentUser"})
    ET.SubElement(principal, "UserId").text = sid
    ET.SubElement(principal, "LogonType").text = "InteractiveToken"
    ET.SubElement(principal, "RunLevel").text = "LeastPrivilege"
    settings = ET.SubElement(task, "Settings")
    ET.SubElement(settings, "MultipleInstancesPolicy").text = "IgnoreNew"
    ET.SubElement(settings, "Enabled").text = "false"
    ET.SubElement(settings, "Hidden").text = "false"
    ET.SubElement(settings, "AllowStartOnDemand").text = "false"
    actions = ET.SubElement(task, "Actions", {"Context": "AgentUser"})
    action = ET.SubElement(actions, "Exec")
    ET.SubElement(action, "Command").text = argv[0]
    ET.SubElement(action, "Arguments").text = subprocess.list2cmdline(argv[1:])
    ET.SubElement(action, "WorkingDirectory").text = cwd
    return ET.tostring(task, encoding="unicode")


def render_autostart_preview(
    *, family: str, candidate: str, config_directory: str, user_sid: str | None = None,
) -> dict:
    """Pure renderer: no path creation, process execution or service mutation.

    These disabled definitions are review material, not registration-ready.
    The fixed entry point checks the protected configuration and exits.
    It cannot start the Agent; activation remains a separate gate.
    """
    if family not in {"windows", "macos", "linux"}:
        raise ValueError("unsupported native autostart platform")
    root = _absolute_path(candidate, family)
    config = _absolute_path(config_directory, family)
    first = tuple(part.casefold() for part in root.parts)
    second = tuple(part.casefold() for part in config.parts)
    if first[:len(second)] == second or second[:len(first)] == first:
        raise ValueError("candidate and configuration must be separate")
    python = root / "venv" / ("Scripts" if family == "windows" else "bin")
    python /= "python.exe" if family == "windows" else "python"
    argv = [str(python), "-I", "-m", _MODULE, "--check-config", str(config / "agent.json")]
    cwd = str(config)
    if family == "windows":
        if user_sid is None:
            raise ValueError("Windows current user SID required")
        content = _windows_xml(argv, cwd, user_sid)
        name, format_name = _TASK_NAME, "task_scheduler_xml"
    elif family == "macos":
        if user_sid is not None:
            raise ValueError("unexpected Windows SID")
        content = plistlib.dumps({
            "Label": _LABEL, "ProgramArguments": argv, "WorkingDirectory": cwd,
            "Disabled": True, "RunAtLoad": False, "KeepAlive": False,
            "ProcessType": "Background",
        }, sort_keys=True).decode("utf-8")
        name, format_name = _LABEL, "launch_agent_plist"
    else:
        if user_sid is not None:
            raise ValueError("unexpected Windows SID")
        # The ':' executable prefix suppresses environment expansion in
        # ExecStart. No [Install] target and no automatic restart.
        if cwd != cwd.rstrip() or "\\" in cwd:
            raise ValueError("unsupported systemd working directory")
        working_directory = cwd.replace("%", "%%")
        invocation = ":" + " ".join(_systemd_quote(arg) for arg in argv)
        content = (
            "[Unit]\nDescription=Remote MCP Commander disabled review definition\n"
            "RefuseManualStart=yes\n\n[Service]\nType=exec\n"
            f"WorkingDirectory={working_directory}\n"
            f"ExecStart={invocation}\nRestart=no\nUMask=0077\nNoNewPrivileges=yes\n"
        )
        name, format_name = _UNIT, "systemd_user_unit"
    return {
        "ok": True, "status": "autostart_preview", "platform": family,
        "name": name, "format": format_name, "definition": content,
        "definition_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "expected_config": str(config / "agent.json"),
        "registered": False, "activated": False, "activation_ready": False,
    }


def native_autostart_preview(*, candidate: str, config_directory: str) -> dict:
    try:
        if os.name == "nt" and sys.platform == "win32":
            family, sid = "windows", current_user_sid()
        elif sys.platform == "darwin":
            family, sid = "macos", None
        elif sys.platform == "linux":
            family, sid = "linux", None
        else:
            raise ValueError("unsupported native platform")
        return render_autostart_preview(
            family=family, candidate=candidate, config_directory=config_directory, user_sid=sid,
        )
    except (OSError, ValueError):
        return {"ok": False, "status": "preview_rejected", "registered": False, "activated": False}
