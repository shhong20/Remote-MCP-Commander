import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent.windows_file_handles import read_verified_windows_file


def test_invalid_read_bounds(tmp_path: Path) -> None:
    for limit in (0, -1, 1048577):
        with pytest.raises(ValueError, match="limit"):
            read_verified_windows_file(str(tmp_path), tmp_path, max_bytes=limit)


@pytest.mark.skipif(os.name == "nt", reason="non-Windows rejection")
def test_native_handles_unavailable_on_other_platforms(tmp_path: Path) -> None:
    with pytest.raises(OSError, match="unavailable"):
        read_verified_windows_file(str(tmp_path), tmp_path, max_bytes=1)


@pytest.mark.skipif(os.name != "nt", reason="Windows file handle verification")
def test_verified_read_preserves_identity_and_bounds(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "한글.txt"
    data = bytes(range(256)) * 1024
    target.write_bytes(data)
    result = read_verified_windows_file(str(target), root, max_bytes=1024)
    assert result.data == data[:1024] and not result.eof
    assert result.identity.size == len(data)
    assert result.identity.links == 1
    full = read_verified_windows_file(str(target), root, max_bytes=len(data))
    assert full.data == data and full.eof
    assert full.identity == result.identity
    empty = root / "empty.txt"
    empty.touch()
    result = read_verified_windows_file(str(empty), root, max_bytes=1)
    assert result.data == b"" and result.eof


@pytest.mark.skipif(os.name != "nt", reason="Windows file handle verification")
def test_verified_read_rejects_outside_and_hardlinks(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    with pytest.raises(PermissionError):
        read_verified_windows_file(str(outside), root, max_bytes=1024)
    alias = root / "alias.txt"
    os.link(outside, alias)
    with pytest.raises(PermissionError, match="single-link"):
        read_verified_windows_file(str(alias), root, max_bytes=1024)


@pytest.mark.skipif(os.name != "nt", reason="Windows file handle verification")
def test_verified_read_rejects_reparse_point(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    alias = root / "alias.txt"
    try:
        alias.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"Windows symlink creation unavailable: {exc}")
    with pytest.raises(PermissionError, match="reparse"):
        read_verified_windows_file(str(alias), root, max_bytes=1024)
