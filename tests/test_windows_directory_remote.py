import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from remote_mcp_commander.agent.capabilities import native_file_request_allowed
from remote_mcp_commander.agent.windows_directory_remote import plan_windows_directory
from remote_mcp_commander.protocol import WindowsDirectoryPlanBody, WindowsDirectoryPlanRequest


def test_directory_plan_policy_is_windows_read_opt_in_only() -> None:
    for family in ("linux", "darwin", "windows"):
        for verified in (False, True):
            for enabled in (False, True):
                options = dict(
                    family=family, verified_read_enabled=verified,
                    directory_plan_enabled=enabled,
                )
                assert native_file_request_allowed(
                    "directory_windows_plan_request", **options,
                ) == (family == "windows" and verified and enabled)
                assert not native_file_request_allowed(
                    "directory_windows_execute_request", **options,
                )


def test_plan_contract_rejects_mutation_fields() -> None:
    with pytest.raises(ValidationError):
        WindowsDirectoryPlanBody(operation="copy", path="C:/source")
    with pytest.raises(ValidationError):
        WindowsDirectoryPlanBody(operation="mkdir", path="C:/target", destination="C:/other")
    with pytest.raises(ValidationError):
        WindowsDirectoryPlanBody.model_validate(
            {"operation": "mkdir", "path": "C:/target", "exclusive_maintenance": True},
        )


def test_disabled_planner_does_not_touch_paths(tmp_path: Path) -> None:
    request = WindowsDirectoryPlanRequest(
        request_id="test", operation="mkdir", path=str(tmp_path / "missing"),
    )
    reply = plan_windows_directory(request, roots=[tmp_path])
    assert reply.rejected and reply.plan_sha256 is None
    assert not (tmp_path / "missing").exists()


@pytest.mark.skipif(os.name != "nt", reason="native Windows planning")
def test_mkdir_plan_is_read_only_and_digest_is_bound(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / "one" / "two"
    request = WindowsDirectoryPlanRequest(
        request_id="test", operation="mkdir", path=str(target),
    )
    first = plan_windows_directory(request, roots=[root], enabled=True)
    again = plan_windows_directory(request, roots=[root], enabled=True)
    assert not first.rejected and first.directory_count == 2
    assert first.plan_sha256 and first.plan_sha256 == again.plan_sha256
    assert not target.exists()
    (root / "one").mkdir()
    changed = plan_windows_directory(request, roots=[root], enabled=True)
    assert not changed.rejected and changed.directory_count == 1
    assert changed.plan_sha256 != first.plan_sha256
    assert not target.exists()


@pytest.mark.skipif(os.name != "nt", reason="native Windows planning")
def test_copy_plan_is_read_only_and_rejects_cross_root(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    source = root / "source"
    source.mkdir(parents=True)
    (source / "a.txt").write_bytes(b"data")
    target = root / "target"
    request = WindowsDirectoryPlanRequest(
        request_id="test", operation="copy", path=str(source), destination=str(target),
    )
    first = plan_windows_directory(request, roots=[root], enabled=True)
    assert not first.rejected and first.file_count == 1 and first.total_bytes == 4
    assert first.directory_count == 1 and first.plan_sha256
    assert not target.exists()
    (source / "a.txt").write_bytes(b"edit")
    changed = plan_windows_directory(request, roots=[root], enabled=True)
    assert changed.plan_sha256 and changed.plan_sha256 != first.plan_sha256
    other = tmp_path / "other"
    other.mkdir()
    denied = plan_windows_directory(
        request.model_copy(update={"destination": str(other / "target")}),
        roots=[root, other], enabled=True,
    )
    assert denied.rejected and denied.plan_sha256 is None
    assert not (other / "target").exists()
