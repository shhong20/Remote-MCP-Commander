"""Windows signed-input verification only; never authorizes runtime installation."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from remote_mcp_commander.agent.windows_trust_paths import verified_trust_inputs
from remote_mcp_commander.offline_runtime import verify_offline_closure
from remote_mcp_commander.runtime_lock import (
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


def verify_windows_signed_inputs(
    *, runtime_bundle: Path, package_bundle: Path,
    trusted_package_keys: Path, trusted_runtime_keys: Path,
    verify_dependencies: bool = False,
) -> dict:
    """Check signature, package binding, wheel bytes and target under pinned handles.

    The current interpreter is a trusted local prerequisite. No alternate
    interpreter, code installation, or execution from the bundle is permitted.
    Optional dependency resolution is isolated and wheel-only. Successful
    verification is not authorization to install. Ancestors outside
    the inspected roots must be protected by the operator.
    """
    if os.name != "nt" or sys.platform != "win32":
        raise RuntimeLockError("Windows signed-input verification requires native Windows")
    target = inspect_runtime_target(sys.executable)
    if target.system != "windows":
        raise RuntimeLockError("native Windows interpreter required")
    try:
        with verified_trust_inputs(
            package_bundle, runtime_bundle, trusted_package_keys, trusted_runtime_keys,
        ) as summary:
            resolved, signature, digest = _verify_lock_signature(
                runtime_bundle, trusted_runtime_keys,
            )
            lock, package_wheel = _verify_runtime_inputs(
                runtime_bundle=resolved, package_bundle=package_bundle,
                trusted_package_keys=trusted_package_keys, current_target=target,
            )
            if verify_dependencies:
                verify_offline_closure(resolved / WHEELHOUSE_DIRNAME, lock, package_wheel)
            _assert_lock_signature_unchanged(resolved, signature, digest)
            result = {
                "ok": True, "install_ready": False,
                "scope": (
                    "signed_inputs_and_closure" if verify_dependencies else "signed_inputs_only"
                ),
                "dependency_closure_verified": verify_dependencies,
                "target": lock.target.model_dump(mode="json"),
                "package_version": lock.package_version,
                "wheel_count": len(lock.wheels),
                "directories": summary.directories, "files": summary.files,
            }
        return result
    except (OSError, ValueError, RuntimeSigningError, RuntimeLockError):
        raise RuntimeLockError("Windows signed-input verification failed") from None
