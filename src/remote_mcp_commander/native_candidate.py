"""Install authenticated wheels into a new, non-activated runtime candidate."""
from __future__ import annotations

import importlib.metadata
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from packaging.utils import canonicalize_name

from remote_mcp_commander.agent import native_credentials, windows_credentials
from remote_mcp_commander.agent.credential_store import create_private_directory
from remote_mcp_commander.native_stage import _check_separation, _guard
from remote_mcp_commander.offline_runtime import (
    _MAX_REPORT,
    _hashed_wheel_uri,
    _isolated_env,
    _verify_report,
    verify_offline_closure,
)
from remote_mcp_commander.runtime_lock import (
    WHEELHOUSE_DIRNAME,
    RuntimeLock,
    RuntimeLockError,
    _verify_runtime_inputs,
    inspect_runtime_target,
)
from remote_mcp_commander.runtime_signing import (
    RuntimeSigningError,
    _assert_lock_signature_unchanged,
    _verify_lock_signature,
)


def _run_local(command: list[str], scratch: Path) -> None:
    options = {"umask": 0o077} if os.name == "posix" else {}
    try:
        subprocess.run(
            command, cwd=scratch, env=_isolated_env(scratch), check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300, **options,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeLockError("candidate installation command failed") from None


def _protect_posix_candidate(root: Path) -> None:
    """Tighten only newly generated files under the private candidate.

    Never traverse a symlink, cross devices or modify a hardlinked file.
    The caller owns the newly created candidate; same-UID concurrency is
    excluded by the installation contract.
    """
    with native_credentials._private_parent(root / "venv") as (parent, uid):
        device = os.fstat(parent).st_dev
        count = 0

        def visit(fd: int, relative: str, depth: int) -> None:
            nonlocal count
            if depth > 32:
                raise RuntimeLockError("candidate protection depth exceeded")
            for name in os.listdir(fd):
                count += 1
                if count > 50_000:
                    raise RuntimeLockError("candidate protection entry limit exceeded")
                child = f"{relative}/{name}" if relative else name
                named = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(named.st_mode):
                    if (
                        sys.platform == "linux" and child == "venv/lib64"
                        and named.st_uid == uid and os.readlink(name, dir_fd=fd) == "lib"
                    ):
                        continue
                    raise PermissionError("unexpected candidate symlink")
                directory = stat.S_ISDIR(named.st_mode)
                if not directory and not stat.S_ISREG(named.st_mode):
                    raise PermissionError("unsupported candidate object")
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                if directory:
                    flags |= os.O_DIRECTORY
                handle = os.open(name, flags, dir_fd=fd)
                try:
                    info = os.fstat(handle)
                    if (
                        (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)
                        or info.st_dev != device or info.st_uid != uid
                        or stat.S_IMODE(info.st_mode) & 0o7000
                        or (not directory and (not stat.S_ISREG(info.st_mode)
                                              or info.st_nlink != 1))
                    ):
                        raise PermissionError("candidate protection identity rejected")
                    mode = stat.S_IMODE(info.st_mode) & 0o700
                    os.fchmod(handle, mode)
                    final = os.fstat(handle)
                    if (
                        stat.S_IMODE(final.st_mode) != mode
                        or final.st_uid != uid or final.st_nlink != info.st_nlink
                    ):
                        raise PermissionError("candidate protection mode rejected")
                    if directory:
                        visit(handle, child, depth + 1)
                finally:
                    os.close(handle)

        visit(parent, "", 0)


def _venv_layout(root: Path) -> tuple[Path, Path]:
    if os.name == "nt":
        return root / "Scripts" / "python.exe", root / "Lib" / "site-packages"
    return root / "bin" / "python", root / "lib" / "python3.11" / "site-packages"


def _check_regular(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
    ):
        raise RuntimeLockError("candidate layout rejected")


def _installed_metadata(site: Path, lock: RuntimeLock) -> None:
    """Read distribution metadata without importing installed modules or .pth files."""
    _check_regular(site, directory=True)
    expected = {item.normalized_name: item.version for item in lock.wheels}
    observed = {}
    for item in importlib.metadata.distributions(path=[str(site)]):
        try:
            name = canonicalize_name(item.metadata["Name"])
            version = item.version
        except (TypeError, ValueError, AttributeError, KeyError):
            raise RuntimeLockError("installed distribution metadata invalid") from None
        if name in observed:
            raise RuntimeLockError("duplicate installed distribution")
        observed[name] = version
    if observed != expected:
        raise RuntimeLockError("installed distribution set differs from signed lock")


def _requirements(wheelhouse: Path, lock: RuntimeLock) -> str:
    return "".join(
        f"{_hashed_wheel_uri(wheelhouse, item)} --hash=sha256:{item.sha256}\n"
        for item in lock.wheels
    )


def install_runtime_candidate(
    *, destination: Path, runtime_bundle: Path, package_bundle: Path,
    trusted_package_keys: Path, trusted_runtime_keys: Path,
) -> dict:
    """Install a candidate only, using trusted Python and the pinned pip version.

    Reauthenticate signed inputs before any write and retain source guards
    through installation. The destination must be new and have a protected
    parent. Generated venv files still need OS-specific ACL/ownership and
    integrity qualification before activation. Never run the installed
    interpreter after wheel installation, switch services, or remove existing
    files. A failed candidate may remain for local review.
    """
    sources = (package_bundle, runtime_bundle, trusted_package_keys, trusted_runtime_keys)
    _check_separation(destination, sources)
    target = inspect_runtime_target(sys.executable)
    with _guard(*sources):
        resolved, signature, digest = _verify_lock_signature(runtime_bundle, trusted_runtime_keys)
        lock, package_wheel = _verify_runtime_inputs(
            runtime_bundle=resolved, package_bundle=package_bundle,
            trusted_package_keys=trusted_package_keys, current_target=target,
        )
        wheelhouse = resolved / WHEELHOUSE_DIRNAME
        verify_offline_closure(wheelhouse, lock, package_wheel)
        create_private_directory(destination)
        scratch = destination / "install-evidence"
        venv = destination / "venv"
        if os.name == "nt":
            # Create private inheritable ACLs before any generated files exist.
            windows_credentials.create_private_directory(scratch, inheritable=True)
            windows_credentials.create_private_directory(venv, inheritable=True)
        else:
            create_private_directory(scratch)
            create_private_directory(venv)
        _run_local(
            [sys.executable, "-I", "-m", "venv", "--copies", "--without-pip", str(venv)],
            scratch,
        )
        if os.name == "posix":
            _protect_posix_candidate(destination)
        python, site = _venv_layout(venv)
        _check_regular(python)
        _check_regular(site, directory=True)
        config = venv / "pyvenv.cfg"
        _check_regular(config)
        if config.stat().st_size > 16384:
            raise RuntimeLockError("candidate venv configuration rejected")
        settings = dict(
            (key.strip().lower(), value.strip().lower())
            for line in config.read_text(encoding="utf-8").splitlines()
            if "=" in line for key, value in [line.split("=", 1)]
        )
        if settings.get("include-system-site-packages") != "false":
            raise RuntimeLockError("candidate must exclude system site packages")
        requirements = scratch / "locked-requirements.txt"
        with requirements.open("x", encoding="ascii") as stream:
            stream.write(_requirements(wheelhouse, lock))
        report = scratch / "pip-report.json"
        _run_local([
            sys.executable, "-I", "-m", "pip", "--python", str(python),
            "--disable-pip-version-check", "--no-cache-dir", "--no-input",
            "install", "--no-index", "--only-binary=:all:", "--no-deps",
            "--require-hashes", "--no-compile", "--report", str(report),
            "-r", str(requirements),
        ], scratch)
        _check_regular(report)
        if not 0 < report.stat().st_size <= _MAX_REPORT:
            raise RuntimeLockError("candidate report size rejected")
        _verify_report(json.loads(report.read_bytes()), wheelhouse, lock)
        _installed_metadata(site, lock)
        if os.name == "posix":
            _protect_posix_candidate(destination)
        _assert_lock_signature_unchanged(resolved, signature, digest)
    return {
        "ok": True, "status": "installed_candidate", "activated": False,
        "install_ready": False, "activation_ready": False,
        "package_version": lock.package_version, "lock_sha256": digest,
        "wheel_count": len(lock.wheels),
    }


def install_candidate_cli(**kwargs) -> dict:
    try:
        return install_runtime_candidate(**kwargs)
    except (OSError, ValueError, RuntimeLockError, RuntimeSigningError):
        return {"ok": False, "status": "rejected_or_requires_local_review", "activated": False}
