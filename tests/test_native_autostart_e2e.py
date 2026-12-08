"""Native parser checks; disabled disposable registration on hosted CI only."""
from __future__ import annotations

import json
import os
import plistlib
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from remote_mcp_commander.agent.windows_credential_acl import current_user_sid
from remote_mcp_commander.native_autostart import render_autostart_preview

_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"


def _ci_only(family):
    return (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("COMMANDER_CI_AUTOSTART_PREVIEW") == "1"
        and sys.platform == family
    )


def _run(argv, *, check=True):
    return subprocess.run(
        argv, check=check, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=30,
    )


@pytest.mark.skipif(not _ci_only("linux"), reason="hosted Linux native parser")
def test_systemd_native_verify(tmp_path):
    tool = shutil.which("systemd-analyze")
    assert tool, "systemd-analyze required on Linux CI"
    # Resolve actual runner Python and provide only a disposable candidate path.
    candidate = tmp_path.resolve() / "runtime"
    config = tmp_path.resolve() / "config with spaces %n"
    launcher = candidate / "venv" / "bin" / "python"
    launcher.parent.mkdir(parents=True)
    launcher.symlink_to(Path(sys.executable).resolve())
    config.mkdir()
    preview = render_autostart_preview(
        family="linux", candidate=str(candidate), config_directory=str(config),
    )
    unit = tmp_path / "remote-mcp-agent.service"
    unit.write_text(preview["definition"], encoding="utf-8")
    result = _run([tool, "verify", str(unit)], check=False)
    assert result.returncode == 0, result.stderr
    assert "Unknown key" not in result.stderr
    assert not preview["registered"]


@pytest.mark.skipif(not _ci_only("darwin"), reason="hosted macOS native parser")
def test_launchagent_native_parser_and_disposable_registration(tmp_path):
    candidate = tmp_path.resolve() / "runtime"
    config = tmp_path.resolve() / "config"
    config.mkdir()
    preview = render_autostart_preview(
        family="macos", candidate=str(candidate), config_directory=str(config),
    )
    label = "org.remote-mcp-commander.preview-ci." + secrets.token_hex(16)
    original = tmp_path / "preview.plist"
    original.write_text(preview["definition"], encoding="utf-8")
    _run(["/usr/bin/plutil", "-lint", str(original)])
    definition = plistlib.loads(preview["definition"].encode())
    assert definition["Disabled"] and not definition["RunAtLoad"] and not definition["KeepAlive"]
    # Never register a command that launches an Agent. This fixture only uses
    # /usr/bin/true, no credentials, network, restart, login hook or privilege.
    definition["Label"] = label
    definition["ProgramArguments"] = ["/usr/bin/true"]
    definition["Disabled"] = False
    fixture = tmp_path / "fixture.plist"
    fixture.write_bytes(plistlib.dumps(definition))
    domain = f"gui/{os.getuid()}"
    target = f"{domain}/{label}"
    _run(["/bin/launchctl", "print", domain])
    assert _run(["/bin/launchctl", "print", target], check=False).returncode != 0
    created = False
    try:
        _run(["/bin/launchctl", "bootstrap", domain, str(fixture)])
        created = True
        status = _run(["/bin/launchctl", "print", target]).stdout
        assert label in status and "/usr/bin/true" in status
        assert "state = running" not in status
    finally:
        if created:
            _run(["/bin/launchctl", "bootout", target])
            assert _run(["/bin/launchctl", "print", target], check=False).returncode != 0


@pytest.mark.skipif(not _ci_only("win32"), reason="hosted Windows native parser")
def test_task_scheduler_disabled_disposable_registration(tmp_path):
    candidate = tmp_path.resolve() / "runtime"
    config = tmp_path.resolve() / "config"
    config.mkdir()
    preview = render_autostart_preview(
        family="windows", candidate=str(candidate), config_directory=str(config),
        user_sid=current_user_sid(),
    )
    # Parse the actual generated XML with Task Scheduler's COM parser before
    # registration. Register only a disabled inert copy under a random name.
    source = tmp_path / "preview.xml"
    source.write_text(preview["definition"], encoding="utf-8")
    task = "RemoteMcpCommanderPreviewCi_" + secrets.token_hex(16)
    root = ET.fromstring(preview["definition"])
    command = root.find(f"{{{_NS}}}Actions/{{{_NS}}}Exec/{{{_NS}}}Command")
    args = root.find(f"{{{_NS}}}Actions/{{{_NS}}}Exec/{{{_NS}}}Arguments")
    assert command is not None and args is not None
    command.text = str(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe")
    args.text = "/d /c exit 0"
    ET.register_namespace("", _NS)
    fixture = tmp_path / "fixture.xml"
    fixture.write_text(ET.tostring(root, encoding="unicode"), encoding="utf-8")
    script = tmp_path / "fixture.ps1"
    script.write_text(
        """
param([string]$Preview, [string]$Fixture, [string]$Name)
$ErrorActionPreference = 'Stop'
if ($Name -notmatch '^RemoteMcpCommanderPreviewCi_[a-f0-9]{32}$') { throw 'name' }
$service = New-Object -ComObject 'Schedule.Service'
$service.Connect()
$definition = $service.NewTask(0)
$definition.XmlText = [IO.File]::ReadAllText($Preview)
if ($definition.Settings.Enabled -or $definition.Triggers.Item(1).Enabled) {
    throw 'preview unexpectedly enabled'
}
if ($definition.Principal.RunLevel -ne 0 -or $definition.Principal.LogonType -ne 3) {
    throw 'preview principal mismatch'
}
$folder = $service.GetFolder('\\')
$existing = $null
try { $existing = $folder.GetTask($Name) } catch {
    if ($_.Exception.HResult -ne -2147024894) { throw }
}
if ($null -ne $existing) { throw 'fixture already exists' }
$definition.XmlText = [IO.File]::ReadAllText($Fixture)
$created = $false
try {
    # TASK_CREATE=2, TASK_LOGON_INTERACTIVE_TOKEN=3. Never update or start.
    $registered = $folder.RegisterTaskDefinition(
        $Name, $definition, 2, $definition.Principal.UserId, $null, 3, $null)
    $created = $true
    if ($registered.Enabled -or $registered.State -ne 1) { throw 'not disabled' }
    if ($registered.Definition.Actions.Item(1).Arguments -ne '/d /c exit 0') {
        throw 'fixture action mismatch'
    }
    Write-Output '{"registered_disabled":true,"started":false}'
} finally {
    if ($created) { $folder.DeleteTask($Name, 0) }
}
""",
        encoding="utf-8",
    )
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = _run([
        str(powershell), "-NoProfile", "-NonInteractive", "-File", str(script),
        "-Preview", str(source), "-Fixture", str(fixture), "-Name", task,
    ], check=False)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip()) == {"registered_disabled": True, "started": False}
