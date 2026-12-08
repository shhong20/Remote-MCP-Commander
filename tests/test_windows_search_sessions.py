import asyncio
import os
from pathlib import Path

import pytest

from remote_mcp_commander.agent import search_session_ops, windows_search
from remote_mcp_commander.agent.search_session_ops import FileSearchSessionManager
from remote_mcp_commander.protocol import FileSearchResult

_OPTIONS = dict(
    mode="content", file_glob="*.txt", case_sensitive=False,
    page_size=50, max_results=1000,
)


@pytest.mark.asyncio
async def test_pending_windows_search_can_be_stopped(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(search_session_ops, "is_windows", lambda: True)
    entered = asyncio.Event()
    loop = asyncio.get_running_loop()
    manager = FileSearchSessionManager(roots=[tmp_path], windows_read_enabled=True)

    def worker(*args, **kwargs):
        loop.call_soon_threadsafe(entered.set)
        assert kwargs["cancel_event"].wait(5)
        return FileSearchResult(request_id="start")  # Even a late success must not publish.

    monkeypatch.setattr(search_session_ops, "search_verified_windows", worker)
    sid = "a" * 32
    task = asyncio.create_task(manager.start("start", sid, str(tmp_path), "x", **_OPTIONS))
    try:
        await asyncio.wait_for(entered.wait(), 3)
        duplicate = await manager.start("duplicate", sid, str(tmp_path), "x", **_OPTIONS)
        assert duplicate.rejected
        assert (await manager.stop("stop", sid)).stopped
        page = await asyncio.wait_for(task, 5)
        assert page.rejected and page.error == "search cancelled"
        assert (await manager.more("more", sid, 5)).rejected
        assert not (await manager.list_sessions("list")).sessions
        assert not manager._pending
    finally:
        await manager.stop("cleanup", sid)
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_cancelled_windows_start_signals_worker(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(search_session_ops, "is_windows", lambda: True)
    manager = FileSearchSessionManager(roots=[tmp_path], windows_read_enabled=True)
    entered = asyncio.Event()
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()

    def worker(*args, **kwargs):
        loop.call_soon_threadsafe(entered.set)
        if kwargs["cancel_event"].wait(5):
            loop.call_soon_threadsafe(stopped.set)
        return FileSearchResult(request_id="start")

    monkeypatch.setattr(search_session_ops, "search_verified_windows", worker)
    sid = "b" * 32
    task = asyncio.create_task(manager.start("start", sid, str(tmp_path), "x", **_OPTIONS))
    try:
        await asyncio.wait_for(entered.wait(), 3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.wait_for(stopped.wait(), 3)
        assert not manager._pending
        assert not (await manager.list_sessions("list")).sessions
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.skipif(os.name != "nt", reason="Windows native search session")
@pytest.mark.asyncio
async def test_native_search_session_pages_over_200_matches(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "data.txt"
    target.write_text("needle\n" * 205, encoding="utf-8")
    manager = FileSearchSessionManager(roots=[root], windows_read_enabled=True)
    sid = "c" * 32
    first = await manager.start("start", sid, str(root), "needle", **_OPTIONS)
    assert not first.rejected, first.error
    assert first.total_matches == 205 and first.returned_count == 50
    target.unlink()  # Subsequent pages come from retained results, not a rescan.
    tail = await manager.more("tail", sid, 2, offset=-2)
    assert [item.line for item in tail.matches] == [204, 205]
    second = await manager.more("next", sid, 50)
    assert second.offset == 50 and second.next_offset == 100
    assert (await manager.list_sessions("list")).sessions[0].cursor == 100
    assert (await manager.stop("stop", sid)).stopped
    assert (await manager.more("missing", sid, 1)).rejected


def test_cancelled_native_search_does_not_begin_traversal(monkeypatch, tmp_path: Path) -> None:
    from threading import Event

    event = Event()
    event.set()

    def unexpected(*args, **kwargs):
        pytest.fail("cancelled search started traversal")

    monkeypatch.setattr(windows_search, "list_verified_tree", unexpected)
    with pytest.raises(InterruptedError, match="cancelled"):
        windows_search.search_verified_windows(
            "cancelled", str(tmp_path), "needle", roots=[tmp_path], mode="files",
            file_glob=None, case_sensitive=False, max_results=1000,
            include_hidden=False, cancel_event=event,
        )
