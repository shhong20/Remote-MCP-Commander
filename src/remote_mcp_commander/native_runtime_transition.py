"""Read-only planning of updates between independently reviewed native candidates."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from packaging.version import Version

from remote_mcp_commander.native_candidate_audit import audit_candidate
from remote_mcp_commander.native_service_stage import verify_service_definition
from remote_mcp_commander.runtime_lock import RuntimeLockError
from remote_mcp_commander.runtime_signing import RuntimeSigningError

_DIGEST = re.compile(r"[a-f0-9]{64}")
_PATHS = (
    "destination", "state_directory", "service_directory",
    "runtime_bundle", "package_bundle", "trusted_package_keys", "trusted_runtime_keys",
)
_IDENTITY = ("credential", "agent_id", "gateway_ws")


def _separate(old: dict, new: dict) -> None:
    """Reject overlapping writable candidate/evidence directories on either side."""
    owned = ("destination", "state_directory", "service_directory")

    def key(path):
        if not isinstance(path, Path) or not path.is_absolute():
            raise ValueError("absolute native lifecycle paths required")
        resolved = path.resolve(strict=True)
        if resolved.parts != path.parts:
            raise ValueError("canonical native lifecycle paths required")
        return tuple(part.casefold() for part in resolved.parts)

    for left, right in ((old, new), (new, old)):
        for name in owned:
            first = key(left[name])
            for other in _PATHS:
                second = key(right[other])
                if first[:len(second)] == second or second[:len(first)] == first:
                    raise RuntimeLockError("update candidates or evidence overlap")


def _qualified(options: dict) -> dict:
    for name in (
        "expected_inventory_sha256", "expected_review_sha256",
        "expected_base_sha256", "expected_launcher_sha256",
    ):
        if not isinstance(options[name], str) or not _DIGEST.fullmatch(options[name]):
            raise ValueError("independent lifecycle digests required")
    service = verify_service_definition(**options)
    if (
        not service["ok"] or service["status"] != "disabled_definition_verified"
        or service["registered"] or service["activated"] or service["activation_ready"]
    ):
        raise RuntimeLockError("candidate review or disabled service definition rejected")
    signed = audit_candidate(
        **{name: options[name] for name in (
            "destination", "runtime_bundle", "package_bundle",
            "trusted_package_keys", "trusted_runtime_keys", "expected_inventory_sha256",
        )},
    )
    if (
        not signed["ok"] or not signed["baseline_matched"]
        or signed["inventory_sha256"] != options["expected_inventory_sha256"]
    ):
        raise RuntimeLockError("signed candidate baseline rejected")
    return {
        "candidate": str(options["destination"]),
        "version": signed["package_version"], "lock_sha256": signed["lock_sha256"],
        "inventory_sha256": signed["inventory_sha256"],
        "review_sha256": options["expected_review_sha256"],
        "definition_sha256": service["definition_sha256"],
    }


def plan_runtime_transition(*, previous: dict, proposed: dict, operation: str) -> dict:
    """Validate two inactive candidates and describe a transition without applying it.

    The caller supplies independently retained digests for both candidates.
    The previous candidate is not assumed to be a live installation.
    Neither a running service nor an active pointer is inspected or changed.
    Rollback planning requires an explicitly requested older signed version.
    """
    if operation not in {"update", "rollback"}:
        raise ValueError("explicit update or rollback required")
    if any(previous[name] != proposed[name] for name in _IDENTITY):
        raise RuntimeLockError("device identity or credential path differs")
    _separate(previous, proposed)
    old = _qualified(previous)
    new = _qualified(proposed)
    if old["lock_sha256"] == new["lock_sha256"]:
        raise RuntimeLockError("same signed runtime lock")
    old_version, new_version = Version(old["version"]), Version(new["version"])
    if operation == "update" and new_version <= old_version:
        raise RuntimeLockError("update must target a newer signed version")
    if operation == "rollback" and new_version >= old_version:
        raise RuntimeLockError("rollback must target an older signed version")
    evidence = {
        "schema_version": 1, "operation": operation, "previous": old, "proposed": new,
        "agent_id": previous["agent_id"], "gateway_ws": previous["gateway_ws"],
        "credential_path": str(previous["credential"]),
    }
    digest = hashlib.sha256(json.dumps(
        evidence, sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()
    return {
        "ok": True, "status": "transition_planned", "operation": operation,
        "previous_version": old["version"], "proposed_version": new["version"],
        "plan_sha256": digest, "previous_inventory_sha256": old["inventory_sha256"],
        "proposed_inventory_sha256": new["inventory_sha256"],
        "applied": False, "activated": False, "activation_ready": False,
        "live_service_verified": False,
    }
