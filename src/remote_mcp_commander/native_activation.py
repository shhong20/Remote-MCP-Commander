"""Read-only activation preflight; no service registration or execution."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from remote_mcp_commander.agent.credential_store import read_token
from remote_mcp_commander.native_bootstrap import (
    verify_bootstrap,
    verify_bootstrap_payloads,
    verify_bootstrap_prefix,
)
from remote_mcp_commander.native_candidate_audit import audit_candidate
from remote_mcp_commander.native_stage import _check_separation
from remote_mcp_commander.runtime_lock import RuntimeLockError
from remote_mcp_commander.runtime_signing import RuntimeSigningError

_DIGEST = re.compile(r"[a-f0-9]{64}")
_AGENT = re.compile(r"[A-Za-z0-9_.-]{1,128}")


def _validate_identity(agent_id: str, gateway_ws: str) -> None:
    if not _AGENT.fullmatch(agent_id) or agent_id in {".", ".."}:
        raise ValueError("invalid Agent ID")
    if any(ord(char) <= 32 or ord(char) >= 127 for char in gateway_ws):
        raise ValueError("invalid Gateway address")
    if "\\" in gateway_ws:
        raise ValueError("invalid Gateway address")
    parsed = urlsplit(gateway_ws)
    if (
        parsed.scheme != "wss" or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or parsed.path != f"/ws/agent/{agent_id}"
        or parsed.query or parsed.fragment or "?" in gateway_ws or "#" in gateway_ws
        or (parsed.port is not None and not 1 <= parsed.port <= 65535)
    ):
        raise ValueError("explicit secure Gateway WebSocket identity required")


def activation_preflight(
    *, destination: Path, runtime_bundle: Path, package_bundle: Path,
    trusted_package_keys: Path, trusted_runtime_keys: Path,
    expected_inventory_sha256: str, credential: Path, agent_id: str, gateway_ws: str,
    expected_base_sha256: str | None = None, expected_launcher_sha256: str | None = None,
    bootstrap_payload_manifest: dict[str, str] | None = None,
    expected_payload_manifest_sha256: str | None = None,
    require_exact_bootstrap_prefix: bool = False,
) -> dict:
    """Validate prerequisites without issuing an activation authorization.

    The inventory digest must be independently retained by the operator.
    It does not prove interpreter provenance. The native token is read only
    to validate format and storage policy; it is never returned or hashed.
    An optional independently approved payload manifest extends the bootstrap
    check without granting activation or proving full distribution coverage.
    No environment variables, existing service, or Gateway connection are used.
    """
    if not _DIGEST.fullmatch(expected_inventory_sha256):
        raise ValueError("independent inventory digest required")
    if (expected_base_sha256 is None) != (expected_launcher_sha256 is None):
        raise ValueError("both independent bootstrap digests are required")
    if (bootstrap_payload_manifest is None) != (expected_payload_manifest_sha256 is None):
        raise ValueError("both bootstrap payload manifest inputs are required")
    if bootstrap_payload_manifest is not None and expected_base_sha256 is None:
        raise ValueError("base and launcher digests are required with a payload manifest")
    if type(require_exact_bootstrap_prefix) is not bool:
        raise ValueError("explicit boolean bootstrap prefix policy required")
    if require_exact_bootstrap_prefix and bootstrap_payload_manifest is None:
        raise ValueError("bootstrap payload manifest required for exact prefix coverage")
    _validate_identity(agent_id, gateway_ws)
    _check_separation(credential, (
        destination, package_bundle, runtime_bundle, trusted_package_keys, trusted_runtime_keys,
    ))
    if not credential.is_absolute():
        raise ValueError("absolute credential file required")
    token = read_token(credential)
    if len(token) < 16 or token.startswith("change-" + "me-"):
        raise ValueError("invalid Agent credential")
    del token
    result = audit_candidate(
        destination=destination, runtime_bundle=runtime_bundle, package_bundle=package_bundle,
        trusted_package_keys=trusted_package_keys, trusted_runtime_keys=trusted_runtime_keys,
        expected_inventory_sha256=expected_inventory_sha256,
    )
    if not result["ok"] or not result["baseline_matched"]:
        raise RuntimeLockError("candidate inventory baseline not verified")
    bootstrap = {}
    if expected_base_sha256 is not None and expected_launcher_sha256 is not None:
        bootstrap = verify_bootstrap(
            destination, expected_base_sha256=expected_base_sha256,
            expected_launcher_sha256=expected_launcher_sha256,
        )
    payload = {}
    if bootstrap_payload_manifest is not None:
        verifier = (
            verify_bootstrap_prefix if require_exact_bootstrap_prefix else verify_bootstrap_payloads
        )
        payload = verifier(
            manifest=bootstrap_payload_manifest,
            expected_manifest_sha256=expected_payload_manifest_sha256,
        )
        if (
            not payload["payload_manifest_matched"]
            or payload["payload_manifest_sha256"] != expected_payload_manifest_sha256
        ):
            raise RuntimeLockError("bootstrap payload manifest not verified")
        if (
            require_exact_bootstrap_prefix
            and payload.get("prefix_file_coverage_matched") is not True
        ):
            raise RuntimeLockError("exact bootstrap prefix coverage not verified")
    # Preserve existing review bindings when the optional evidence is absent.
    # A manifest-bearing review binds the exact independent digest.
    binding_inputs = {
        "agent_id": agent_id, "gateway_ws": gateway_ws, "candidate": str(destination),
        "credential_path": str(credential), "inventory": result["inventory_sha256"],
        "lock": result["lock_sha256"],
        "base_sha256": expected_base_sha256, "launcher_sha256": expected_launcher_sha256,
    }
    if payload:
        binding_inputs["payload_manifest_sha256"] = payload["payload_manifest_sha256"]
    if require_exact_bootstrap_prefix:
        binding_inputs["require_exact_bootstrap_prefix"] = True
    binding = hashlib.sha256(json.dumps(
        binding_inputs, sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()
    return {
        "ok": True, "status": "preflight_checked", "activated": False,
        "activation_ready": False, "binding_sha256": binding,
        "inventory_sha256": result["inventory_sha256"],
        "checks": {
            "candidate_baseline": True, "signed_payloads": True,
            "credential_storage": True, "gateway_identity": True,
            "gateway_connectivity": False, "interpreter_provenance": False,
            "service_registration": False, **bootstrap,
            "payload_manifest_matched": False, "full_distribution_verified": False,
            "prefix_file_coverage_matched": False,
            **payload,
        },
    }


def activation_preflight_cli(**kwargs) -> dict:
    try:
        return activation_preflight(**kwargs)
    except (OSError, ValueError, RuntimeLockError, RuntimeSigningError):
        return {
            "ok": False, "status": "preflight_rejected",
            "activated": False, "activation_ready": False,
        }
