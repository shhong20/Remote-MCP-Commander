"""Read-only native bootstrap checks, not full Python distribution attestation."""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath

from remote_mcp_commander.agent.windows_file_handles import (
    _final_path,
    _identity,
    _kernel32,
    _open_handle,
    _read_prefix,
)
from remote_mcp_commander.agent.windows_paths import resolve_existing_windows_path
from remote_mcp_commander.native_candidate import _venv_layout
from remote_mcp_commander.runtime_lock import RuntimeLockError

_DIGEST = re.compile(r"[a-f0-9]{64}")
_MAX_EXECUTABLE = 128 * 1024**2


def _windows_file_sha256(path: Path, *, allow_empty: bool = False) -> str:
    canonical = resolve_existing_windows_path(str(path))
    if canonical.parts != path.parts:
        raise RuntimeLockError("bootstrap executable path rejected")
    kernel = _kernel32()
    with _open_handle(kernel, canonical, directory=False) as handle:
        before = _identity(kernel, handle)
        if (
            before.attributes & stat.FILE_ATTRIBUTE_DIRECTORY
            or not (0 if allow_empty else 1) <= before.size <= _MAX_EXECUTABLE
            or _final_path(kernel, handle).parts != canonical.parts
        ):
            raise RuntimeLockError("bootstrap executable metadata rejected")
        digest = hashlib.sha256()
        size = 0
        while size < before.size:
            data = _read_prefix(kernel, handle, min(1024**2, before.size - size))
            if not data:
                raise RuntimeLockError("bootstrap executable read incomplete")
            size += len(data)
            digest.update(data)
        if (
            _read_prefix(kernel, handle, 1)
            or _identity(kernel, handle) != before
            or _final_path(kernel, handle).parts != canonical.parts
        ):
            raise RuntimeLockError("bootstrap executable changed")
        return digest.hexdigest()


def _file_sha256(path: Path, *, allow_empty: bool = False) -> str:
    """Bounded hash of a regular file with identity checks around the read."""
    if os.name == "nt":
        return _windows_file_sha256(path, allow_empty=allow_empty)
    named = path.lstat()
    if (
        not stat.S_ISREG(named.st_mode)
        or getattr(named, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        or not (0 if allow_empty else 1) <= named.st_size <= _MAX_EXECUTABLE
    ):
        raise RuntimeLockError("bootstrap executable metadata rejected")

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mode,
                info.st_mtime_ns, info.st_ctime_ns)

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if identity(before) != identity(named):
            raise RuntimeLockError("bootstrap executable identity changed")
        digest = hashlib.sha256()
        size = 0
        while data := os.read(fd, 1024**2):
            size += len(data)
            if size > before.st_size:
                raise RuntimeLockError("bootstrap executable grew")
            digest.update(data)
        if (
            size != before.st_size or identity(os.fstat(fd)) != identity(before)
            or identity(path.lstat()) != identity(before)
        ):
            raise RuntimeLockError("bootstrap executable changed")
        return digest.hexdigest()
    finally:
        os.close(fd)


def _read_venv_home(config: Path) -> Path:
    info = config.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        or not 0 < info.st_size <= 16384
    ):
        raise RuntimeLockError("bootstrap configuration rejected")
    settings = {}
    with config.open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise RuntimeLockError("bootstrap configuration too large")
    for line in raw.decode("utf-8").splitlines():
        if "=" not in line:
            raise RuntimeLockError("bootstrap configuration invalid")
        key, value = (part.strip() for part in line.split("=", 1))
        if key in settings:
            raise RuntimeLockError("duplicate bootstrap configuration")
        settings[key] = value
    if settings.get("include-system-site-packages", "").lower() != "false":
        raise RuntimeLockError("bootstrap must exclude system site packages")
    home = Path(settings.get("home", ""))
    if not home.is_absolute():
        raise RuntimeLockError("bootstrap home must be absolute")
    return home


def verify_bootstrap(
    candidate: Path, *, expected_base_sha256: str, expected_launcher_sha256: str,
) -> dict:
    """Compare independently trusted base and candidate launcher hashes.

    Windows venv launchers and POSIX copied interpreters may have different
    bytes from their base executable. No candidate program is executed.
    The trusted running Python and protected base/candidate paths remain
    prerequisites; this does not authenticate stdlib, shared libraries,
    interpreter loaders or the OS.
    """
    for digest in (expected_base_sha256, expected_launcher_sha256):
        if not _DIGEST.fullmatch(digest):
            raise ValueError("independent bootstrap digests required")
    base_input = Path(sys._base_executable)
    base = base_input.resolve(strict=True)
    launcher, _ = _venv_layout(candidate / "venv")
    if launcher.resolve(strict=True).parts != launcher.parts:
        raise RuntimeLockError("candidate launcher must be canonical")
    home = _read_venv_home(candidate / "venv" / "pyvenv.cfg")
    if home.resolve(strict=True) != base_input.parent.resolve(strict=True):
        raise RuntimeLockError("candidate bootstrap home differs from trusted interpreter")
    if _file_sha256(base) != expected_base_sha256:
        raise RuntimeLockError("base executable digest mismatch")
    if _file_sha256(launcher) != expected_launcher_sha256:
        raise RuntimeLockError("candidate launcher digest mismatch")
    return {
        "base_executable_matched": True, "candidate_launcher_matched": True,
        "bootstrap_home_matched": True, "interpreter_provenance": False,
    }


def _windows_reserved_part(part: str) -> bool:
    """Apply Windows name rules even on POSIX, retaining Python 3.11 support."""
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def verify_bootstrap_payloads(
    *, manifest: dict[str, str], expected_manifest_sha256: str,
) -> dict:
    """Check an independently approved subset of the base Python distribution.

    Paths are relative to the trusted running interpreter's base prefix.
    The independent digest must originate outside this verifier. This is
    not a completeness proof: unlisted files, native loader dependencies,
    OS trust and protection against same-user writes remain separate gates.
    Never run a candidate interpreter or generate a trust baseline here.
    """
    if (
        not isinstance(expected_manifest_sha256, str)
        or not _DIGEST.fullmatch(expected_manifest_sha256)
        or not isinstance(manifest, dict)
        or not 1 <= len(manifest) <= 20_000
    ):
        raise ValueError("independent bounded bootstrap payload manifest required")
    entries = dict(manifest)
    seen = set()
    for name, digest in entries.items():
        if not isinstance(name, str) or not 1 <= len(name) <= 1024:
            raise ValueError("invalid bootstrap payload name")
        relative = PurePosixPath(name)
        if (
            not relative.parts or relative.is_absolute() or relative.as_posix() != name
            or any(
                part in {".", ".."} or part.endswith((" ", "."))
                or any(ord(char) < 32 or ord(char) == 127 or char in '<>:"\\|?*'
                       for char in part)
                or _windows_reserved_part(part)
                for part in relative.parts
            )
            or name.casefold() in seen
            or not isinstance(digest, str) or not _DIGEST.fullmatch(digest)
        ):
            raise ValueError("invalid or ambiguous bootstrap payload manifest entry")
        seen.add(name.casefold())
    evidence = hashlib.sha256(json.dumps(
        {"schema_version": 1, "files": entries},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")).hexdigest()
    if evidence != expected_manifest_sha256:
        raise RuntimeLockError("independent bootstrap payload manifest digest mismatch")
    prefix = Path(sys.base_prefix)
    root = prefix.resolve(strict=True)
    if not root.is_dir():
        raise RuntimeLockError("base Python prefix rejected")
    total = 0
    for name, digest in sorted(entries.items()):
        path = root
        parts = PurePosixPath(name).parts
        for index, part in enumerate(parts):
            path = path / part
            info = path.lstat()
            if (
                stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0)
                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                or not (
                    stat.S_ISREG(info.st_mode) if index == len(parts) - 1
                    else stat.S_ISDIR(info.st_mode)
                )
            ):
                raise RuntimeLockError("bootstrap payload path rejected")
        if path.resolve(strict=True).parts != path.parts:
            raise RuntimeLockError("bootstrap payload path is not canonical")
        total += info.st_size
        if total > 2 * 1024**3:
            raise RuntimeLockError("bootstrap payload byte bound exceeded")
        if _file_sha256(path, allow_empty=True) != digest:
            raise RuntimeLockError(f"bootstrap payload digest mismatch: {name!r}")
    return {
        "payload_manifest_matched": True, "payload_files_checked": len(entries),
        "payload_manifest_sha256": evidence, "interpreter_provenance": False,
        "full_distribution_verified": False,
    }


def _prefix_snapshot(root: Path) -> dict:
    """Bounded metadata inventory; never traverse links or reparse points."""
    records = {}
    seen = set()
    pending = [root]
    root_device = root.lstat().st_dev
    total = 0
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as children:
            for child in children:
                path = Path(child.path)
                name = path.relative_to(root).as_posix()
                if len(records) >= 40_000 or len(name) > 1024 or name.casefold() in seen:
                    raise RuntimeLockError("bootstrap prefix inventory bound or ambiguity")
                seen.add(name.casefold())
                # Windows DirEntry.stat reports zero device/inode values.
                # Use fresh non-following path metadata on every platform.
                info = path.lstat()
                if (
                    stat.S_ISLNK(info.st_mode)
                    or getattr(info, "st_file_attributes", 0)
                    & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
                    or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                    or info.st_dev != root_device
                ):
                    raise RuntimeLockError("unsupported bootstrap prefix entry")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                else:
                    total += info.st_size
                    if info.st_size > _MAX_EXECUTABLE or total > 2 * 1024**3:
                        raise RuntimeLockError("bootstrap prefix byte bound exceeded")
                records[name] = (
                    info.st_mode, info.st_dev, info.st_ino, info.st_size,
                    info.st_mtime_ns, info.st_ctime_ns,
                )
    return records


def verify_bootstrap_prefix(
    *, manifest: dict[str, str], expected_manifest_sha256: str,
) -> dict:
    """Require exact regular-file coverage of a dedicated base Python prefix.

    Intended for independently provisioned, protected standalone distributions.
    Shared system prefixes and linked layouts are not supported by this gate.
    The caller must obtain the manifest independently; do not self-enroll the
    local runtime. Exact prefix coverage does not establish OS loader trust,
    out-of-prefix dependencies or protection against concurrent same-user writes.
    No candidate program is executed.
    """
    entries = dict(manifest)
    # Authenticate and validate the supplied manifest before enumerating a tree.
    verified = verify_bootstrap_payloads(
        manifest=entries, expected_manifest_sha256=expected_manifest_sha256,
    )
    root = Path(sys.base_prefix).resolve(strict=True)
    executable = Path(sys._base_executable).resolve(strict=True)
    if root == root.parent or not executable.is_relative_to(root):
        raise RuntimeLockError("dedicated bootstrap prefix required")
    if executable.relative_to(root).as_posix() not in entries:
        raise RuntimeLockError("base executable absent from bootstrap manifest")
    before = _prefix_snapshot(root)
    files = {name for name, item in before.items() if stat.S_ISREG(item[0])}
    if files != set(entries):
        raise RuntimeLockError("bootstrap prefix file coverage mismatch")
    # Compare bytes again within the observed inventory interval.
    verify_bootstrap_payloads(
        manifest=entries, expected_manifest_sha256=expected_manifest_sha256,
    )
    if _prefix_snapshot(root) != before:
        raise RuntimeLockError("bootstrap prefix changed during verification")
    return {
        **verified, "prefix_file_coverage_matched": True,
        "prefix_files_checked": len(files), "full_distribution_verified": False,
        "interpreter_provenance": False,
    }
