import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from remote_mcp_commander import native_install as installer


@pytest.mark.parametrize("family", ["linux", "windows", "macos"])
def test_native_layout_under_home(tmp_path, family):
    home = tmp_path / "home with spaces"
    local = home / "AppData" / "Local"
    paths = installer.native_paths(family, home, local_app_data=local)
    for path in (paths.application, paths.configuration, paths.credential, paths.state):
        assert Path(path).is_relative_to(home)
    assert paths.configuration != paths.credential
    assert not home.exists()


def test_windows_local_appdata_scope(tmp_path):
    for local in (None, Path("relative"), tmp_path / "elsewhere"):
        with pytest.raises(ValueError):
            installer.native_paths("windows", tmp_path / "home", local_app_data=local)


def test_unknown_platform_and_relative_home(tmp_path):
    with pytest.raises(ValueError):
        installer.native_paths("other", tmp_path)
    with pytest.raises(ValueError):
        installer.native_paths("linux", Path("relative"))


def test_new_destination_does_not_create(tmp_path):
    target = tmp_path / "new" / "config"
    result = installer.inspect_destination(target, directory=False, uid=None)
    # macOS tmp paths may have a symbolic ancestor; reject rather than follow it.
    if result.status == "fail":
        assert result.detail == "symlink or reparse point"
    else:
        assert result.status == "pass"
    assert not target.exists() and not target.parent.exists()


def test_existing_destination_and_wrong_type(tmp_path):
    root = tmp_path.resolve()
    target = root / "config"
    target.write_text("private content")
    result = installer.inspect_destination(target, directory=False, uid=None)
    assert result.status == "warn"
    assert installer.inspect_destination(target, directory=True, uid=None).status == "fail"
    assert "private content" not in repr(result)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_posix_owner_only_and_symlink(tmp_path):
    root = tmp_path.resolve()
    target = root / "token"
    target.write_text("private token")
    target.chmod(0o644)
    assert installer.inspect_destination(target, directory=False, uid=os.getuid()).status == "fail"
    target.chmod(0o600)
    assert installer.inspect_destination(target, directory=False, uid=os.getuid()).status == "warn"
    link = root / "link"
    link.symlink_to(target)
    result = installer.inspect_destination(link, directory=False, uid=os.getuid())
    assert result.status == "fail" and result.detail == "symlink or reparse point"


def test_reparse_attribute():
    info = SimpleNamespace(
        st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
    )
    assert installer._unsafe_component(info)


def test_plan_is_never_install_ready_and_is_read_only(tmp_path, monkeypatch, capsys):
    home = tmp_path.resolve() / "home"
    monkeypatch.setattr(installer.Path, "home", lambda: home)
    monkeypatch.setenv("LOCALAPPDATA", str(home / "AppData" / "Local"))
    code = installer.main(["plan"])
    result = json.loads(capsys.readouterr().out)
    assert result["platform"] == installer.native_adapter().family
    assert result["mode"] == "read_only_plan" and result["install_ready"] is False
    assert code == (0 if result["ok"] else 1)
    assert not home.exists()
    assert {"artifact_trust", "credential_protection", "autostart"} <= {
        item["name"] for item in result["checks"] if item["status"] == "warn"
    }
