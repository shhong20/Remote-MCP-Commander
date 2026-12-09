"""Restricted wheel-only dependency resolution for already authenticated inputs."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import zipfile
from email.parser import BytesParser
from email.policy import compat32
from html import escape
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename

from remote_mcp_commander.runtime_lock import (
    MAX_METADATA_BYTES,
    MAX_WHEEL_ARCHIVE_ENTRIES,
    LockedWheel,
    RuntimeLock,
    RuntimeLockError,
)

_MAX_REPORT = 8 * 1024 * 1024


def _require_local_metadata(path: Path, record: LockedWheel) -> None:
    """Reject direct references in all requirements, even inactive markers."""
    try:
        name, version, _, tags = parse_wheel_filename(path.name)
        if (
            name != record.normalized_name or str(version) != record.version
            or {str(tag) for tag in tags} != set(record.tags)
        ):
            raise RuntimeLockError("wheel filename and metadata disagree")
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            names = [entry.filename for entry in entries]
            if (
                len(entries) > MAX_WHEEL_ARCHIVE_ENTRIES
                or len(set(names)) != len(names)
            ):
                raise RuntimeLockError("wheel archive entries rejected")
            matches = [entry for entry in entries if entry.filename.endswith(".dist-info/METADATA")]
            if len(matches) != 1 or matches[0].file_size > MAX_METADATA_BYTES:
                raise RuntimeLockError("wheel metadata rejected")
            metadata = BytesParser(policy=compat32).parsebytes(archive.read(matches[0]))
        if metadata.defects or metadata.get_all("Requires"):
            raise RuntimeLockError("unsupported wheel dependency metadata")
        for value in metadata.get_all("Requires-Dist") or ():
            requirement = Requirement(str(value))
            if requirement.url is not None:
                raise RuntimeLockError("direct dependency references are prohibited")
    except (OSError, ValueError, zipfile.BadZipFile):
        raise RuntimeLockError("wheel dependency metadata rejected") from None


def _isolated_env(root: Path) -> dict[str, str]:
    # Never inherit pip settings, proxies, Python module paths, or credentials.
    env = {
        "HOME": str(root), "USERPROFILE": str(root),
        "APPDATA": str(root), "LOCALAPPDATA": str(root),
        "XDG_CONFIG_HOME": str(root), "XDG_CONFIG_DIRS": str(root),
        "TMP": str(root), "TEMP": str(root), "TMPDIR": str(root),
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_NO_INDEX": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_CACHE_DIR": "1",
        "PIP_NO_INPUT": "1",
    }
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot")
        if not system_root or not Path(system_root).is_absolute():
            raise RuntimeLockError("Windows system root unavailable")
        env["SystemRoot"] = system_root
        env["WINDIR"] = system_root
    return env


def _verify_report(payload: object, wheelhouse: Path, lock: RuntimeLock) -> None:
    expected = {item.normalized_name: item for item in lock.wheels}
    seen = set()
    # Fixed diagnostic codes only. Never expose the report, URLs, paths or metadata.
    stage = "report_schema_or_pip_version"
    try:
        if not isinstance(payload, dict) or payload.get("pip_version") != lock.target.pip_version:
            raise ValueError
        stage = "install_list_or_count"
        installs = payload["install"]
        if not isinstance(installs, list) or len(installs) != len(expected):
            raise ValueError
        for item in installs:
            stage = "distribution_identity_or_version"
            metadata = item["metadata"]
            name = canonicalize_name(metadata["name"])
            record = expected[name]
            if name in seen or metadata["version"] != record.version:
                raise ValueError
            stage = "local_source_url"
            source = item["download_info"]
            url = urlsplit(source["url"])
            if url.scheme != "file" or url.netloc or url.query or url.fragment:
                raise ValueError
            stage = "local_source_path"
            local = Path(url2pathname(url.path))
            if not local.is_absolute() or local != wheelhouse / record.filename:
                raise ValueError
            stage = "archive_sha256_missing"
            observed = source["archive_info"]["hashes"]["sha256"]
            if not isinstance(observed, str) or not observed:
                raise ValueError
            stage = "archive_sha256_mismatch"
            if observed != record.sha256:
                raise ValueError
            seen.add(name)
        stage = "distribution_set"
        if seen != set(expected):
            raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RuntimeLockError(
            "offline resolver report does not match authenticated wheels: " + stage,
        ) from None


def _hashed_wheel_uri(wheelhouse: Path, record: LockedWheel) -> str:
    return (wheelhouse / record.filename).as_uri() + "#sha256=" + record.sha256


def _locked_links(wheelhouse: Path, lock: RuntimeLock) -> str:
    return "<!doctype html><html><body>\n" + "".join(
        f'<a href="{escape(_hashed_wheel_uri(wheelhouse, item), quote=True)}">'
        f'{escape(item.filename)}</a>\n'
        for item in lock.wheels
    ) + "</body></html>\n"


def verify_offline_closure(wheelhouse: Path, lock: RuntimeLock, package_wheel: LockedWheel) -> None:
    """No installation: run the current trusted interpreter with isolated pip.

    Caller must retain verified input handles or an equivalent protected
    snapshot. The interpreter and scratch parent must be operator-protected.
    This is not a network sandbox; trusted pip and interpreter are required.
    """
    wheelhouse = wheelhouse.resolve(strict=True)
    for record in lock.wheels:
        _require_local_metadata(wheelhouse / record.filename, record)
    if package_wheel not in lock.wheels:
        raise RuntimeLockError("package wheel is not authenticated")
    with tempfile.TemporaryDirectory(prefix="rmc-offline-") as raw:
        root = Path(raw)
        report = root / "report.json"
        # Give pip explicit authenticated SHA-256 link metadata, including
        # transitive wheels. Keep dependency discovery rooted at the app.
        links = root / "locked-links.html"
        links.write_text(_locked_links(wheelhouse, lock), encoding="utf-8")
        command = [
            sys.executable, "-I", "-m", "pip", "--disable-pip-version-check",
            "--no-cache-dir", "--no-input", "install", "--dry-run", "--ignore-installed",
            "--no-index", "--only-binary=:all:", "--find-links", links.as_uri(),
            "--report", str(report), _hashed_wheel_uri(wheelhouse, package_wheel),
        ]
        try:
            subprocess.run(
                command, cwd=root, env=_isolated_env(root),
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120,
            )
            if report.stat().st_size > _MAX_REPORT:
                raise ValueError
            payload = json.loads(report.read_bytes())
        except (OSError, ValueError, subprocess.SubprocessError):
            raise RuntimeLockError("isolated offline resolution failed") from None
        _verify_report(payload, wheelhouse, lock)
