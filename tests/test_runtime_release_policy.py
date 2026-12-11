"""Release policy regressions; compatibility does not authorize runtime intake."""
import json
import sys

import pytest

from remote_mcp_commander import package, runtime_lock


@pytest.mark.parametrize("minor", ["3.12", "3.13", "3.14", "3.15", ""])
def test_builder_rejects_unqualified_python(monkeypatch, minor):
    payload = {"python": minor, **package.BUILD_TOOLCHAIN}
    monkeypatch.setattr(package, "_run", lambda *a, **kw: json.dumps(payload).encode())
    with pytest.raises(package.PackagingError, match="builder Python must be 3.11"):
        package._builder_metadata("fixture-python")


@pytest.mark.parametrize("system,machine,tag", [
    ("linux", "x86_64", "linux-x86_64"),
    ("windows", "amd64", "win-amd64"),
    ("darwin", "arm64", "macosx-11.0-arm64"),
])
@pytest.mark.parametrize("minor", ["3.12", "3.13", "3.14", "3.15"])
def test_runtime_probe_rejects_unqualified_python(monkeypatch, system, machine, tag, minor):
    payload = {
        "implementation": "cpython", "python_version": minor,
        "system": system, "machine": machine, "platform_tag": tag,
        "pip_version": "26.2.1",
    }
    monkeypatch.setattr(runtime_lock, "_run", lambda *a, **kw: json.dumps(payload).encode())
    with pytest.raises(runtime_lock.RuntimeLockError, match="unsupported CPython 3.11"):
        runtime_lock.inspect_runtime_target("fixture-python")


@pytest.mark.skipif(sys.version_info[:2] != (3, 14), reason="actual 3.14 candidate only")
def test_actual_python314_cannot_be_used_as_release_builder():
    with pytest.raises(package.PackagingError, match="builder Python must be 3.11; got 3.14"):
        package._builder_metadata(sys.executable)


@pytest.mark.skipif(sys.version_info[:2] != (3, 14), reason="actual 3.14 candidate only")
def test_actual_python314_cannot_be_used_as_runtime_target():
    with pytest.raises(runtime_lock.RuntimeLockError, match="unsupported CPython 3.11"):
        runtime_lock.inspect_runtime_target(sys.executable)
