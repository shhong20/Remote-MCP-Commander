"""Create-only installation review evidence, never an activation authority."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from remote_mcp_commander.agent.credential_store import create_private_directory
from remote_mcp_commander.native_activation import activation_preflight
from remote_mcp_commander.native_agent_launch import (
    _read_private_config,
    load_native_agent_settings,
)
from remote_mcp_commander.native_autostart import native_autostart_preview
from remote_mcp_commander.native_candidate_audit import _inventory
from remote_mcp_commander.native_stage import _check_separation, _posix_copy, _windows_copy
from remote_mcp_commander.runtime_lock import RuntimeLockError
from remote_mcp_commander.runtime_signing import RuntimeSigningError

_DIGEST = re.compile(r"[a-f0-9]{64}")


def _review_payload(
    *, state_directory: Path, destination: Path, runtime_bundle: Path,
    package_bundle: Path, trusted_package_keys: Path, trusted_runtime_keys: Path,
    expected_inventory_sha256: str, credential: Path, agent_id: str, gateway_ws: str,
    expected_base_sha256: str, expected_launcher_sha256: str,
    bootstrap_payload_manifest: dict[str, str] | None = None,
    expected_payload_manifest_sha256: str | None = None,
    require_exact_bootstrap_prefix: bool = False,
) -> bytes:
    for digest in (
        expected_inventory_sha256, expected_base_sha256, expected_launcher_sha256,
    ):
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise ValueError("independent review digests required")
    if credential.name != "agent-token":
        raise ValueError("native credential filename required")
    config = credential.parent / "agent.json"
    _check_separation(state_directory, (
        destination, runtime_bundle, package_bundle, trusted_package_keys,
        trusted_runtime_keys, credential.parent,
    ))
    config_digest = hashlib.sha256(_read_private_config(config)).hexdigest()
    settings = load_native_agent_settings(config)
    if settings.agent_id != agent_id or settings.gateway_ws != gateway_ws:
        raise RuntimeLockError("configuration identity differs from review request")
    preflight = activation_preflight(
        destination=destination, runtime_bundle=runtime_bundle, package_bundle=package_bundle,
        trusted_package_keys=trusted_package_keys, trusted_runtime_keys=trusted_runtime_keys,
        expected_inventory_sha256=expected_inventory_sha256, credential=credential,
        agent_id=agent_id, gateway_ws=gateway_ws, expected_base_sha256=expected_base_sha256,
        expected_launcher_sha256=expected_launcher_sha256,
        bootstrap_payload_manifest=bootstrap_payload_manifest,
        expected_payload_manifest_sha256=expected_payload_manifest_sha256,
        require_exact_bootstrap_prefix=require_exact_bootstrap_prefix,
    )
    checks = preflight.get("checks", {})
    if (
        not preflight["ok"] or preflight["inventory_sha256"] != expected_inventory_sha256
        or not all(checks.get(name) is True for name in (
            "candidate_baseline", "signed_payloads", "credential_storage",
            "gateway_identity", "base_executable_matched", "candidate_launcher_matched",
            "bootstrap_home_matched",
        ))
    ):
        raise RuntimeLockError("candidate preflight rejected")
    manifest_evidence = {}
    if bootstrap_payload_manifest is not None or expected_payload_manifest_sha256 is not None:
        if (
            not checks.get("payload_manifest_matched")
            or checks.get("payload_manifest_sha256") != expected_payload_manifest_sha256
        ):
            raise RuntimeLockError("review bootstrap payload evidence rejected")
        manifest_evidence = {
            "payload_manifest_sha256": expected_payload_manifest_sha256,
            "payload_files_checked": checks["payload_files_checked"],
            "full_distribution_verified": False,
        }
    if require_exact_bootstrap_prefix:
        if checks.get("prefix_file_coverage_matched") is not True:
            raise RuntimeLockError("review exact bootstrap prefix coverage rejected")
        manifest_evidence.update(
            require_exact_bootstrap_prefix=True,
            prefix_files_checked=checks["prefix_files_checked"],
        )
    preview = native_autostart_preview(
        candidate=str(destination), config_directory=str(credential.parent),
    )
    if not preview["ok"] or preview["registered"] or preview["activated"]:
        raise RuntimeLockError("disabled definition preview rejected")
    if hashlib.sha256(_read_private_config(config)).hexdigest() != config_digest:
        raise RuntimeLockError("configuration changed during review")
    return json.dumps({
        "schema_version": 1, "status": "reviewed_candidate",
        "candidate": str(destination), "config_directory": str(credential.parent),
        "inventory_sha256": preflight["inventory_sha256"],
        "binding_sha256": preflight["binding_sha256"],
        "definition_sha256": preview["definition_sha256"],
        "config_sha256": config_digest, "platform": preview["platform"],
        "activated": False, "registered": False, "activation_ready": False,
        **manifest_evidence,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _verify_evidence(state_directory: Path, payload: bytes) -> str:
    digest = hashlib.sha256(payload).hexdigest()
    records = _inventory(state_directory)
    if set(records) != {".", "review.json"}:
        raise RuntimeLockError("unexpected review directory contents")
    record = records["review.json"]
    if (
        record["kind"] != "file" or record["size"] != len(payload)
        or record["sha256"] != digest
    ):
        raise RuntimeLockError("review evidence mismatch")
    return digest


def prepare_installation_review(*, state_directory: Path, **kwargs) -> dict:
    """Create a new protected review record only after fresh checks.

    Never change an active pointer, register a service or execute a candidate.
    Failure may leave protected partial evidence; no automatic deletion.
    """
    payload = _review_payload(state_directory=state_directory, **kwargs)
    create_private_directory(state_directory)
    with TemporaryDirectory(dir=state_directory) as raw:
        source = Path(raw) / "review.json"
        with source.open("xb") as stream:
            stream.write(payload)
        copy = _windows_copy if os.name == "nt" else _posix_copy
        copy(
            source, state_directory / "review.json", len(payload),
            hashlib.sha256(payload).hexdigest(),
        )
    digest = _verify_evidence(state_directory, payload)
    return _result(digest, "review_created")


def verify_installation_review(
    *, state_directory: Path, expected_review_sha256: str, **kwargs,
) -> dict:
    """Recompute all checks, compare the protected record and independent digest."""
    if not _DIGEST.fullmatch(expected_review_sha256):
        raise ValueError("independent review digest required")
    payload = _review_payload(state_directory=state_directory, **kwargs)
    digest = _verify_evidence(state_directory, payload)
    if digest != expected_review_sha256:
        raise RuntimeLockError("independent review digest mismatch")
    return _result(digest, "review_verified")


def _result(digest: str, status: str) -> dict:
    return {
        "ok": True, "status": status, "review_sha256": digest,
        "registered": False, "activated": False, "activation_ready": False,
    }


def installation_review_cli(*, verify: bool, **kwargs) -> dict:
    try:
        operation = verify_installation_review if verify else prepare_installation_review
        return operation(**kwargs)
    except (OSError, ValueError, RuntimeLockError, RuntimeSigningError):
        return {
            "ok": False, "status": "review_rejected_or_requires_local_review",
            "registered": False, "activated": False, "activation_ready": False,
        }
