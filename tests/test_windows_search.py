import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from remote_mcp_commander.agent import windows_search
from remote_mcp_commander.agent.search_ops import search_files
from remote_mcp_commander.protocol import DirectoryTreeEntry, DirectoryTreeResult


def test_search_budget_charges_failed_reads(monkeypatch, tmp_path: Path) -> None:
    entries = [
        DirectoryTreeEntry(
            name=f"{i}.txt", path=str(tmp_path / f"{i}.txt"),
            relative_path=f"{i}.txt", kind="file", depth=1, size=1,
        )
        for i in range(3)
    ]
    monkeypatch.setattr(
        windows_search, "list_verified_tree",
        lambda *args, **kwargs: DirectoryTreeResult(
            request_id="tree", path=str(tmp_path), entries=entries,
        ),
    )
    monkeypatch.setattr(windows_search, "_MAX_TOTAL_READ_BYTES", 2 * 1048576)
    calls = []

    def denied(*args, **kwargs):
        calls.append(kwargs["max_file_bytes"])
        raise PermissionError("unverified")

    monkeypatch.setattr(windows_search, "read_verified_windows_file", denied)
    result = windows_search.search_verified_windows(
        "search", str(tmp_path), "x", roots=[tmp_path], mode="content",
        file_glob=None, case_sensitive=False, max_results=10, include_hidden=True,
    )
    assert result.truncated and not result.matches
    assert calls == [1048576, 1048576]


def test_search_marks_depth_limited_results(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        windows_search, "list_verified_tree",
        lambda *args, **kwargs: SimpleNamespace(
            rejected=False, path=str(tmp_path), truncated=False,
            entries=[DirectoryTreeEntry(
                name="deep", path=str(tmp_path / "deep"), relative_path="deep",
                kind="directory", depth=5,
            )],
        ),
    )
    result = windows_search.search_verified_windows(
        "search", str(tmp_path), "x", roots=[tmp_path], mode="files",
        file_glob=None, case_sensitive=False, max_results=10, include_hidden=True,
    )
    assert result.truncated and not result.matches


@pytest.mark.skipif(os.name != "nt", reason="Windows native verified search")
@pytest.mark.asyncio
async def test_native_file_and_content_search(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    child = root / "child"
    child.mkdir()
    target = child / "한글.TXT"
    target.write_text("first\nNeedle 한글\nneedle again", encoding="utf-8")
    (root / ".hidden.txt").write_text("needle", encoding="utf-8")
    (root / "binary.txt").write_bytes(b"needle\x00")
    outside = tmp_path / "outside.txt"
    outside.write_text("needle secret", encoding="utf-8")
    os.link(outside, root / "linked.txt")
    options = dict(
        roots=[root], file_glob="*.txt", case_sensitive=False,
        max_results=20, include_hidden=False, windows_read_enabled=True,
    )
    names = await search_files("name", str(root), "한글", mode="files", **options)
    assert not names.rejected, names.error
    assert [Path(match.path) for match in names.matches] == [target]
    content = await search_files("content", str(root), "needle", mode="content", **options)
    assert not content.rejected, content.error
    assert [(Path(m.path), m.line) for m in content.matches] == [(target, 2), (target, 3)]
    assert content.truncated  # The multiply linked file is rejected.
    sensitive = await search_files(
        "case", str(root), "Needle", mode="content",
        **{**options, "case_sensitive": True, "file_glob": "*.TXT"},
    )
    assert len(sensitive.matches) == 1 and sensitive.matches[0].line == 2
    denied = await search_files("outside", str(tmp_path), "needle", mode="content", **options)
    assert denied.rejected
    disabled = await search_files(
        "disabled", str(root), "needle", mode="content",
        **{**options, "windows_read_enabled": False},
    )
    assert disabled.rejected


@pytest.mark.skipif(os.name != "nt", reason="Windows native verified search")
@pytest.mark.asyncio
async def test_native_search_skips_reparse_directory(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("needle", encoding="utf-8")
    try:
        (root / "alias").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Windows symlink creation unavailable: {exc}")
    result = await search_files(
        "search", str(root), "needle", roots=[root], mode="content",
        file_glob=None, case_sensitive=False, max_results=20, windows_read_enabled=True,
    )
    assert not result.rejected, result.error
    assert not result.matches
