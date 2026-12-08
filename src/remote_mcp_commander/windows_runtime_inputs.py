"""Windows signed-input verification only; never authorizes runtime installation."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from remote_mcp_commander.agent.windows_trust_paths import verified_trust_inputs
from remote_mcp_commander.runtime_lock import (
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
) -> dict:
    """Check signature, package binding, wheel bytes and target under pinned handles.

    The current interpreter is a trusted local prerequisite. No alternate
    interpreter, dependency resolution, code installation, or execution from
    the bundle is permitted. Successful metadata and signature checks are not
    proof of dependency closure or authorization to install. Ancestors outside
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
            lock, _ = _verify_runtime_inputs(
                runtime_bundle=resolved, package_bundle=package_bundle,
                trusted_package_keys=trusted_package_keys, current_target=target,
            )
            _assert_lock_signature_unchanged(resolved, signature, digest)
            result = {
                "ok": True, "scope": "signed_inputs_only", "install_ready": False,
                "dependency_closure_verified": False,
                "target": lock.target.model_dump(mode="json"),
                "package_version": lock.package_version,
                "wheel_count": len(lock.wheels),
                "directories": summary.directories, "files": summary.files,
            }
        return result
    except (OSError, ValueError, RuntimeSigningError, RuntimeLockError):
        raise RuntimeLockError("Windows signed-input verification failed") from None
