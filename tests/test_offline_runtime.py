import hashlib
import os
import zipfile
from types import SimpleNamespace

import pytest

from remote_mcp_commander import offline_runtime as offline
from remote_mcp_commander import package
from remote_mcp_commander.runtime_lock import LockedWheel, RuntimeLockError


def record():
    return LockedWheel(
        name="fixture", normalized_name="fixture", version="1.0",
        filename="fixture-1.0-py3-none-any.whl", sha256="a" * 64, size=100,
        tags=["py3-none-any"],
    )


@pytest.mark.parametrize("dependency", [
    "other @ https://example.invalid/pkg.whl",
    "other @ file:///tmp/pkg.whl",
    "other @ https://example.invalid/pkg.whl ; python_version < '2'",
    "other @ git+https://example.invalid/repo",
    "not a valid requirement !!!",
])
def test_reject_direct_or_invalid_dependencies(tmp_path, dependency):
    item = record()
    path = tmp_path / item.filename
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "fixture-1.0.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: fixture\nVersion: 1.0\n"
            f"Requires-Dist: {dependency}\n\n",
        )
    with pytest.raises(RuntimeLockError):
        offline._require_local_metadata(path, item)


def test_normal_dependency_metadata(tmp_path):
    item = record()
    path = tmp_path / item.filename
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "fixture-1.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: fixture\nVersion: 1.0\n"
            "Requires-Dist: other>=1; python_version >= '3.11'\n\n",
        )
    offline._require_local_metadata(path, item)


def test_environment_is_allowlisted(tmp_path, monkeypatch):
    for name in (
        "PIP_FIND_LINKS", "PIP_INDEX_URL", "PYTHONPATH", "HTTPS_PROXY", "TOKEN",
    ):
        monkeypatch.setenv(name, "untrusted")
    env = offline._isolated_env(tmp_path)
    assert env["PIP_CONFIG_FILE"] == os.devnull
    assert env["PIP_NO_INDEX"] == "1"
    assert not set(env) & {
        "PIP_FIND_LINKS", "PIP_INDEX_URL", "PYTHONPATH", "HTTPS_PROXY", "TOKEN",
    }


@pytest.mark.parametrize("tamper", [None, "url", "hash", "version", "pip", "extra", "missing"])
def test_exact_local_report(tmp_path, tamper):
    item = record()
    lock = SimpleNamespace(wheels=[item], target=SimpleNamespace(pip_version="26.2.1"))
    report_item = {
        "metadata": {"name": "fixture", "version": "1.0"},
        "download_info": {
            "url": (tmp_path / item.filename).as_uri(),
            "archive_info": {"hashes": {"sha256": item.sha256}},
        },
    }
    report = {"pip_version": "26.2.1", "install": [report_item]}
    if tamper == "url":
        report_item["download_info"]["url"] = "https://example.invalid/" + item.filename
    elif tamper == "hash":
        report_item["download_info"]["archive_info"]["hashes"]["sha256"] = "b" * 64
    elif tamper == "version":
        report_item["metadata"]["version"] = "2.0"
    elif tamper == "pip":
        report["pip_version"] = "other"
    elif tamper == "extra":
        report["install"].append(report_item)
    elif tamper == "missing":
        report["install"].clear()
    if tamper is None:
        offline._verify_report(report, tmp_path, lock)
    else:
        with pytest.raises(RuntimeLockError):
            offline._verify_report(report, tmp_path, lock)


def test_report_failure_diagnostics_do_not_expose_source(tmp_path):
    item = record()
    lock = SimpleNamespace(wheels=[item], target=SimpleNamespace(pip_version="26.2.1"))
    report = {
        "pip_version": "26.2.1", "install": [{
            "metadata": {"name": "fixture", "version": "1.0"},
            "download_info": {"url": "https://fixture.invalid/private-token"},
        }],
    }
    with pytest.raises(RuntimeLockError, match="local_source_url") as error:
        offline._verify_report(report, tmp_path, lock)
    assert "private-token" not in str(error.value)


@pytest.mark.parametrize("hashes,stage", [
    ({}, "archive_sha256_missing"),
    ({"sha256": "b" * 64}, "archive_sha256_mismatch"),
])
def test_report_rejects_missing_or_incorrect_sha256(tmp_path, hashes, stage):
    item = record()
    lock = SimpleNamespace(wheels=[item], target=SimpleNamespace(pip_version="26.2.1"))
    report = {
        "pip_version": "26.2.1", "install": [{
            "metadata": {"name": "fixture", "version": "1.0"},
            "download_info": {
                "url": (tmp_path / item.filename).as_uri(),
                "archive_info": {"hashes": hashes},
            },
        }],
    }
    with pytest.raises(RuntimeLockError, match=stage):
        offline._verify_report(report, tmp_path, lock)


@pytest.mark.parametrize("payload", [
    b"wheel\r\nbinary\x1aafter-eof\x00\xff\r\n",
    bytes(range(256)) * 8193,
], ids=["binary-control-bytes", "multi-chunk-binary"])
def test_artifact_digest_and_small_read_match_exact_bytes(tmp_path, payload):
    path = tmp_path / "artifact.bin"
    path.write_bytes(payload)
    assert package._sha256_file(path) == (hashlib.sha256(payload).hexdigest(), len(payload))
    assert package._read_small_regular(
        path, limit=len(payload), label="fixture",
    ) == payload
