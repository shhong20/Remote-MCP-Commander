import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import windows_directory_tree
from remote_mcp_commander.agent.filesystem_ops import list_directory_tree
from remote_mcp_commander.protocol import DirectoryEntry


def test_tree_global_directory_budget(monkeypatch, tmp_path: Path) -> None:
    calls = []

    def fake_list(raw, roots, *, limit, include_hidden):
        path = Path(raw)
        calls.append(path)
        entries = [
            DirectoryEntry(name=name, path=str(path / name), kind="directory")
            for name in ("a", "b")
        ]
        return str(path), entries, False, 2

    monkeypatch.setattr(windows_directory_tree, "_list_verified_directory", fake_list)
    monkeypatch.setattr(windows_directory_tree, "_MAX_DIRECTORY_VISITS", 2)
    result = windows_directory_tree.list_verified_tree(
        "tree", str(tmp_path), [tmp_path], depth=5, include_hidden=False,
        per_directory_limit=10, max_entries=100,
    )
    assert result.truncated and result.scanned_directories == len(calls) == 2
    assert len(result.entries) == 4


@pytest.mark.skipif(os.name != "nt", reason="Windows native recursive directory reads")
@pytest.mark.asyncio
async def test_native_tree_depth_hidden_and_bounds(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    child = root / "child"
    child.mkdir()
    (child / "한글.txt").write_bytes(b"hello")
    (root / ".hidden").write_bytes(b"hidden")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"secret")
    options = dict(
        roots=[root], include_hidden=False, per_directory_limit=100,
        max_entries=100, windows_read_enabled=True,
    )
    shallow = await list_directory_tree("shallow", str(root), depth=1, **options)
    assert not shallow.rejected, shallow.error
    assert {entry.relative_path for entry in shallow.entries} == {"child"}
    deep = await list_directory_tree("deep", str(root), depth=2, **options)
    assert not deep.rejected, deep.error
    assert {entry.relative_path for entry in deep.entries} == {"child", "child/한글.txt"}
    assert deep.scanned_directories == 2
    limited = await list_directory_tree(
        "limit", str(root), depth=2, **{**options, "max_entries": 1},
    )
    assert limited.truncated and len(limited.entries) == 1
    hidden = await list_directory_tree(
        "hidden", str(root), depth=2, **{**options, "include_hidden": True},
    )
    assert ".hidden" in {entry.relative_path for entry in hidden.entries}
    denied = await list_directory_tree("outside", str(outside), depth=2, **options)
    assert denied.rejected
    disabled = await list_directory_tree(
        "disabled", str(root), depth=2, **{**options, "windows_read_enabled": False},
    )
    assert disabled.rejected


@pytest.mark.skipif(os.name != "nt", reason="Windows native recursive directory reads")
@pytest.mark.asyncio
async def test_native_tree_skips_link_to_outside(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"secret")
    try:
        (root / "alias").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Windows symlink creation unavailable: {exc}")
    result = await list_directory_tree(
        "tree", str(root), roots=[root], depth=5, include_hidden=True,
        per_directory_limit=100, max_entries=100, windows_read_enabled=True,
    )
    assert not result.rejected, result.error
    assert not result.entries and result.scanned_directories == 1
