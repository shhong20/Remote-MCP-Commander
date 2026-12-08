import os
from pathlib import Path, PureWindowsPath

import pytest

from remote_mcp_commander.agent.windows_paths import (
    parse_local_windows_path,
    resolve_existing_windows_path,
    resolve_windows_workspace,
)


@pytest.mark.parametrize("raw", [
    "C:relative", "relative", r"\rooted", r"\\server\share\file",
    r"\\?\C:\file", r"\\.\C:\file", r"C:\project\..\file",
    r"C:\project\.\file", r"C:\file:stream", r"C:\file.",
    "C:\\file ", r"C:\CON.txt", r"C:\NUL", r"C:\COM¹.log",
    r"C:\LPT9", r"C:\CONOUT$", r"C:\a\b*",
    "C:\\a\x00b", r"C:\a\\b", "C:/a/",
])
def test_ambiguous_windows_paths_are_rejected(raw: str) -> None:
    with pytest.raises(ValueError):
        parse_local_windows_path(raw)


@pytest.mark.parametrize("raw", [
    r"C:\Projects\hello.txt", "D:/Work Space/한글.txt", "C:/",
])
def test_explicit_local_paths(raw: str) -> None:
    assert parse_local_windows_path(raw) == PureWindowsPath(raw)


@pytest.mark.skipif(os.name == "nt", reason="non-Windows rejection")
def test_native_path_validation_is_not_emulated_on_posix() -> None:
    with pytest.raises(OSError, match="unavailable"):
        resolve_existing_windows_path(r"C:\Projects")


@pytest.mark.skipif(os.name != "nt", reason="Windows filesystem")
def test_workspace_root_and_sibling_boundary(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    inside = root / "한글"
    inside.mkdir()
    sibling = tmp_path / "project-other"
    sibling.mkdir()
    assert resolve_windows_workspace(str(root), [root]) == root.resolve()
    assert resolve_windows_workspace(str(inside), [root]) == inside.resolve()
    with pytest.raises(PermissionError):
        resolve_windows_workspace(str(sibling), [root])
    file = inside / "data.txt"
    file.write_text("test", encoding="utf-8")
    with pytest.raises(PermissionError):
        resolve_windows_workspace(str(file), [root])


@pytest.mark.skipif(os.name != "nt", reason="Windows filesystem")
def test_workspace_rejects_symlink_component(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    link = root / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Windows symlink creation unavailable: {exc}")
    with pytest.raises(PermissionError, match="reparse"):
        resolve_windows_workspace(str(link), [root])
