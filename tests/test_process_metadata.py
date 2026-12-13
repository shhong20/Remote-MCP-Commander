import os
from contextlib import nullcontext
from types import SimpleNamespace

import psutil
import pytest

from remote_mcp_commander.agent import system_ops
from remote_mcp_commander.protocol import ProcessInfo


@pytest.mark.asyncio
async def test_live_process_metadata():
    result = await system_ops.process_info("self", os.getpid())
    assert not result.rejected, result.error
    item = result.process
    assert item is not None and item.pid == os.getpid()
    assert item.parent_pid == os.getppid()
    assert item.thread_count >= 1
    assert item.memory_rss > 0 and item.memory_vms > 0
    assert item.cpu_user_seconds >= 0 and item.cpu_system_seconds >= 0
    assert item.elapsed_seconds >= 0
    assert not {"cmdline", "environ", "open_files", "memory"}.intersection(item.model_dump())


class FakeProcess:
    def __init__(self, pid, created=100.0, denied=False):
        self.pid = pid
        self.created = created
        self.denied = denied

    def create_time(self):
        return self.created

    def oneshot(self):
        return nullcontext()

    def name(self):
        return "fixture"

    def _optional(self, value):
        if self.denied:
            raise psutil.AccessDenied(self.pid)
        return value

    def username(self):
        return self._optional("fixture")

    def status(self):
        return self._optional("sleeping")

    def memory_info(self):
        return self._optional(SimpleNamespace(rss=4096, vms=8192))

    def cpu_times(self):
        return self._optional(SimpleNamespace(user=1.5, system=0.5))

    def ppid(self):
        return self._optional(0)

    def num_threads(self):
        return self._optional(2)


def test_metadata_access_denied_is_optional(monkeypatch):
    monkeypatch.setattr(system_ops.psutil, "Process", lambda pid: FakeProcess(pid, denied=True))
    result = system_ops._process_info_sync("denied", 42)
    assert not result.rejected and result.process.create_time_ms == 100000
    for field in (
        "username", "status", "memory_rss", "memory_vms", "parent_pid",
        "thread_count", "cpu_user_seconds", "cpu_system_seconds",
    ):
        assert getattr(result.process, field) is None


def test_reused_pid_rejected(monkeypatch):
    objects = iter([FakeProcess(42), FakeProcess(42, created=101.0)])
    monkeypatch.setattr(system_ops.psutil, "Process", lambda pid: next(objects))
    result = system_ops._process_info_sync("reused", 42)
    assert result.rejected and result.process is None


def test_list_reads_only_until_limit_plus_one(monkeypatch):
    monkeypatch.setattr(system_ops.psutil, "pids", lambda: [0, 100, 30, 10, 20, 40])
    calls = []

    def process(pid):
        calls.append(pid)
        if pid == 20:
            raise psutil.NoSuchProcess(pid)
        return FakeProcess(pid)

    monkeypatch.setattr(system_ops.psutil, "Process", process)
    result = system_ops._list_processes_sync("list", 2)
    assert [item.pid for item in result.processes] == [10, 30]
    assert result.truncated and 100 not in calls and 0 not in calls
    assert result.processes[0].cpu_user_seconds == 1.5
    assert result.processes[0].memory_vms == 8192


def test_legacy_process_metadata_has_optional_defaults():
    old = ProcessInfo.model_validate(dict(pid=1, create_time_ms=1000, name="legacy"))
    assert old.parent_pid is None and old.thread_count is None
    assert old.cpu_user_seconds is None and old.elapsed_seconds is None
    assert old.memory_vms is None
