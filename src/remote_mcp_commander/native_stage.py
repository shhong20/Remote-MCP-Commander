"""Create-only protected staging of signed runtime inputs; never activates code."""
from __future__ import annotations

import ctypes
import hashlib
import os
import stat
import sys
from contextlib import nullcontext
from ctypes import wintypes
from pathlib import Path

from remote_mcp_commander.agent import native_credentials, windows_credentials
from remote_mcp_commander.agent.credential_store import create_private_directory
from remote_mcp_commander.agent.windows_trust_paths import verified_trust_inputs
from remote_mcp_commander.offline_runtime import verify_offline_closure
from remote_mcp_commander.runtime_lock import (
    RUNTIME_LOCK_FILENAME,
    RUNTIME_SIGNATURE_FILENAME,
    WHEELHOUSE_DIRNAME,
    RuntimeLockError,
    _verify_runtime_inputs,
    inspect_runtime_target,
)
from remote_mcp_commander.runtime_signing import (
    RuntimeSigningError,
    _assert_lock_signature_unchanged,
    _verify_lock_signature,
)

_CHUNK = 1024 * 1024
_MAX_BYTES = 512 * _CHUNK


def _copy_checked(source: Path, write, size: int, digest: str) -> None:
    if not 0 < size <= _MAX_BYTES:
        raise RuntimeLockError("stage input size rejected")
    hash_value = hashlib.sha256()
    total = 0
    with source.open("rb") as stream:
        while data := stream.read(_CHUNK):
            total += len(data)
            if total > size:
                raise RuntimeLockError("stage input grew")
            hash_value.update(data)
            write(data)
    if total != size or hash_value.hexdigest() != digest:
        raise RuntimeLockError("stage input hash mismatch")


def _posix_copy(source: Path, target: Path, size: int, digest: str) -> None:
    with native_credentials._private_parent(target) as (parent, uid):
        fd = os.open(
            target.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=parent,
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(os.dup(fd), "wb") as stream:
                _copy_checked(source, stream.write, size, digest)
                stream.flush()
                os.fsync(stream.fileno())
            os.fchmod(fd, 0o400)
            info = os.fstat(fd)
            named = os.stat(target.name, dir_fd=parent, follow_symlinks=False)
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_nlink != 1
                or info.st_size != size
                or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)
            ):
                raise RuntimeLockError("stage file identity rejected")
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)


def _windows_copy(source: Path, target: Path, size: int, digest: str) -> None:
    with windows_credentials._private_parent(target) as (kernel, target, volume, sid, check):
        with windows_credentials._private_security(sid) as attributes:
            handle = kernel.CreateFileW(
                str(target), 0xC0010000, 0, ctypes.byref(attributes), 1, 0x00200000, None,
            )
        if handle is None or handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            initial = windows_credentials._check_file(
                kernel, handle, target, volume, sid, expected_size=0,
            )
            check()
            kernel.WriteFile.argtypes = [
                wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
            ]
            kernel.WriteFile.restype = wintypes.BOOL
            kernel.FlushFileBuffers.argtypes = [wintypes.HANDLE]
            kernel.FlushFileBuffers.restype = wintypes.BOOL

            def write(data):
                count = wintypes.DWORD()
                buffer = ctypes.create_string_buffer(data)
                if not kernel.WriteFile(handle, buffer, len(data), ctypes.byref(count), None):
                    raise ctypes.WinError(ctypes.get_last_error())
                if count.value != len(data):
                    raise RuntimeLockError("stage write incomplete")

            _copy_checked(source, write, size, digest)
            if not kernel.FlushFileBuffers(handle):
                raise ctypes.WinError(ctypes.get_last_error())
            final = windows_credentials._check_file(
                kernel, handle, target, volume, sid, expected_size=size,
            )
            check()
            if final.index != initial.index:
                raise RuntimeLockError("stage file identity changed")
        finally:
            if not kernel.CloseHandle(handle):
                raise ctypes.WinError(ctypes.get_last_error())


def _guard(package: Path, runtime: Path, package_keys: Path, runtime_keys: Path):
    if os.name == "nt":
        return verified_trust_inputs(package, runtime, package_keys, runtime_keys)
    # POSIX uses the existing signed-bundle trust contract. Protected source
    # trees, trust stores and interpreter are local operator prerequisites.
    return nullcontext()


def _check_separation(destination: Path, sources: tuple[Path, ...]) -> None:
    if not destination.is_absolute() or ".." in destination.parts:
        raise ValueError("absolute stage destination required")
    canonical = destination.parent.resolve(strict=True) / destination.name
    if canonical.parts != destination.parts:
        raise ValueError("canonical stage destination required")
    dest = tuple(part.casefold() for part in canonical.parts)
    for source in sources:
        key = tuple(part.casefold() for part in source.resolve(strict=True).parts)
        if dest[:len(key)] == key or key[:len(dest)] == dest:
            raise PermissionError("stage must be separate from inputs and trust stores")


def stage_runtime(
    *, destination: Path, runtime_bundle: Path, package_bundle: Path,
    trusted_package_keys: Path, trusted_runtime_keys: Path,
) -> dict:
    """Stage a new runtime-only snapshot and reauthenticate it before success.

    No environment creation, package installation, service change or overwrite.
    Failed staging may leave partial protected files; never delete or retry
    automatically. A later installer must reverify the staged input.
    """
    sources = (package_bundle, runtime_bundle, trusted_package_keys, trusted_runtime_keys)
    _check_separation(destination, sources)
    target = inspect_runtime_target(sys.executable)
    copy = _windows_copy if os.name == "nt" else _posix_copy
    with _guard(*sources):
        resolved, signature, digest = _verify_lock_signature(runtime_bundle, trusted_runtime_keys)
        lock, _ = _verify_runtime_inputs(
            runtime_bundle=resolved, package_bundle=package_bundle,
            trusted_package_keys=trusted_package_keys, current_target=target,
        )
        # Do not create anything until the original signed inputs pass.
        create_private_directory(destination)
        wheelhouse = destination / WHEELHOUSE_DIRNAME
        create_private_directory(wheelhouse)
        for item in lock.wheels:
            copy(
                resolved / WHEELHOUSE_DIRNAME / item.filename,
                wheelhouse / item.filename, item.size, item.sha256,
            )
        lock_file = resolved / RUNTIME_LOCK_FILENAME
        copy(lock_file, destination / lock_file.name, lock_file.stat().st_size, digest)
        sig_file = resolved / RUNTIME_SIGNATURE_FILENAME
        sig_bytes = sig_file.read_bytes()
        if not 0 < len(sig_bytes) <= 16384:
            raise RuntimeLockError("stage signature size rejected")
        copy(
            sig_file, destination / sig_file.name, len(sig_bytes),
            hashlib.sha256(sig_bytes).hexdigest(),
        )
        _assert_lock_signature_unchanged(resolved, signature, digest)

    with _guard(package_bundle, destination, trusted_package_keys, trusted_runtime_keys):
        staged, staged_signature, staged_digest = _verify_lock_signature(
            destination, trusted_runtime_keys,
        )
        if staged_signature != signature or staged_digest != digest:
            raise RuntimeLockError("staged signature differs from source")
        staged_lock, package_wheel = _verify_runtime_inputs(
            runtime_bundle=staged, package_bundle=package_bundle,
            trusted_package_keys=trusted_package_keys, current_target=target,
        )
        if staged_lock != lock:
            raise RuntimeLockError("staged lock differs from source")
        verify_offline_closure(staged / WHEELHOUSE_DIRNAME, staged_lock, package_wheel)
        _assert_lock_signature_unchanged(staged, staged_signature, staged_digest)
    return {
        "ok": True, "status": "staged_verified", "install_ready": False,
        "activated": False, "package_version": lock.package_version,
        "lock_sha256": digest, "wheel_count": len(lock.wheels),
    }


def stage_runtime_cli(**kwargs) -> dict:
    try:
        return stage_runtime(**kwargs)
    except (OSError, ValueError, RuntimeLockError, RuntimeSigningError):
        return {"ok": False, "status": "rejected_or_requires_local_review", "activated": False}
