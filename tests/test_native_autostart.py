import hashlib
import plistlib
from xml.etree import ElementTree as ET

import pytest

from remote_mcp_commander.native_autostart import render_autostart_preview

_SID = "S-1-5-21-123-456-789-1001"
_NS = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}


def test_windows_definition_disabled_and_interactive():
    result = render_autostart_preview(
        family="windows", candidate=r"C:\Agent & Test\runtime",
        config_directory=r"C:\Agent & Test\config", user_sid=_SID,
    )
    root = ET.fromstring(result["definition"])
    assert root.findtext("t:Settings/t:Enabled", namespaces=_NS) == "false"
    assert root.findtext("t:Triggers/t:LogonTrigger/t:Enabled", namespaces=_NS) == "false"
    assert root.findtext("t:Principals/t:Principal/t:UserId", namespaces=_NS) == _SID
    assert root.findtext("t:Principals/t:Principal/t:RunLevel", namespaces=_NS) == "LeastPrivilege"
    assert root.findtext("t:Actions/t:Exec/t:Command", namespaces=_NS) == (
        r"C:\Agent & Test\runtime\venv\Scripts\python.exe"
    )
    assert root.findtext("t:Actions/t:Exec/t:Arguments", namespaces=_NS) == (
        '-I -m remote_mcp_commander.native_agent_launch --check-config '
        '"C:\\Agent & Test\\config\\agent.json"'
    )
    assert not result["registered"] and not result["activated"]
    assert result["definition_sha256"] == hashlib.sha256(result["definition"].encode()).hexdigest()


def test_macos_definition_has_no_shell_or_autostart():
    result = render_autostart_preview(
        family="macos", candidate="/Users/test/Library/Application Support/runtime",
        config_directory="/Users/test/Library/Application Support/config",
    )
    payload = plistlib.loads(result["definition"].encode())
    assert payload["Disabled"] and not payload["RunAtLoad"] and not payload["KeepAlive"]
    assert payload["ProgramArguments"] == [
        "/Users/test/Library/Application Support/runtime/venv/bin/python",
        "-I", "-m", "remote_mcp_commander.native_agent_launch", "--check-config",
        "/Users/test/Library/Application Support/config/agent.json",
    ]
    assert "EnvironmentVariables" not in payload
    assert not result["activation_ready"]


def test_linux_definition_escapes_specifiers_and_disables_expansion():
    result = render_autostart_preview(
        family="linux", candidate='/home/test/a %n $HOME "quoted"',
        config_directory="/home/test/config %i",
    )
    unit = result["definition"]
    assert 'ExecStart=:"/home/test/a %%n $HOME \\"quoted\\"/venv/bin/python"' in unit
    assert 'WorkingDirectory="/home/test/config %%i"' in unit
    assert "RefuseManualStart=yes" in unit and "[Install]" not in unit
    assert "Restart=no" in unit
    assert not result["activated"]


@pytest.mark.parametrize("family,candidate,config,sid", [
    ("linux", "/home/test/runtime\nExecStart=bad", "/home/test/config", None),
    ("linux", "/home/test/runtime", "/home/test/runtime/config", None),
    ("linux", "/home/test/runtime/../other", "/home/test/config", None),
    ("linux", "relative", "/home/test/config", None),
    ("windows", r"\\server\share\runtime", r"C:\config", _SID),
    ("windows", r"C:\runtime", r"C:\Runtime\config", _SID),
    ("windows", r"C:\runtime\CON", r"C:\config", _SID),
    ("windows", r"C:\runtime", r"C:\config", "SYSTEM"),
])
def test_invalid_preview_paths_and_identity(family, candidate, config, sid):
    with pytest.raises(ValueError):
        render_autostart_preview(
            family=family, candidate=candidate, config_directory=config, user_sid=sid,
        )
