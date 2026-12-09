"""Create-only, disabled service definition staging after fresh review verification."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from remote_mcp_commander.agent.credential_store import create_private_directory
from remote_mcp_commander.native_autostart import native_autostart_preview
from remote_mcp_commander.native_candidate_audit import _inventory
from remote_mcp_commander.native_install_review import _review_payload, _verify_evidence
from remote_mcp_commander.native_stage import _check_separation, _posix_copy, _windows_copy
from remote_mcp_commander.runtime_lock import RuntimeLockError
from remote_mcp_commander.runtime_signing import RuntimeSigningError

_FILENAMES = {
    "windows": "agent-task.xml",
    "macos": "org.remote-mcp-commander.agent.plist",
    "linux": "remote-mcp-agent.service",
}


def _definition(
    *, service_directory: Path, state_directory: Path, expected_review_sha256: str, **kwargs,
) -> tuple[str, bytes]:
    """Recompute review checks and bind the exact disabled definition to them."""
    _check_separation(service_directory, (
        state_directory, kwargs["destination"], kwargs["runtime_bundle"],
        kwargs["package_bundle"], kwargs["trusted_package_keys"],
        kwargs["trusted_runtime_keys"], kwargs["credential"].parent,
    ))
    payload = _review_payload(state_directory=state_directory, **kwargs)
    digest = _verify_evidence(state_directory, payload)
    if digest != expected_review_sha256:
        raise RuntimeLockError("independent review digest mismatch")
    review = json.loads(payload)
    preview = native_autostart_preview(
        candidate=str(kwargs["destination"]),
        config_directory=str(kwargs["credential"].parent),
    )
    if (
        not preview["ok"] or preview["registered"] or preview["activated"]
        or preview["activation_ready"] or preview["platform"] != review["platform"]
    ):
        raise RuntimeLockError("disabled service definition rejected")
    content = preview["definition"].encode("utf-8")
    if hashlib.sha256(content).hexdigest() != review["definition_sha256"]:
        raise RuntimeLockError("service definition differs from review")
    return _FILENAMES[preview["platform"]], content


def _verify_service_file(directory: Path, name: str, content: bytes) -> str:
    digest = hashlib.sha256(content).hexdigest()
    records = _inventory(directory)
    if set(records) != {".", name}:
        raise RuntimeLockError("unexpected staged service directory contents")
    record = records[name]
    if (
        record["kind"] != "file" or record["size"] != len(content)
        or record["sha256"] != digest
    ):
        raise RuntimeLockError("staged service definition mismatch")
    return digest


def _result(name: str, digest: str) -> dict:
    return {
        "ok": True, "status": "disabled_definition_staged", "definition_name": name,
        "definition_sha256": digest, "registered": False, "activated": False,
        "activation_ready": False,
        "blocked_by": [
            "full_interpreter_provenance", "operational_agent_launch_contract",
            "explicit_local_registration_and_activation",
        ],
    }


def prepare_service_definition(*, service_directory: Path, **kwargs) -> dict:
    """Create a new protected disabled service artifact; never register or execute."""
    name, content = _definition(service_directory=service_directory, **kwargs)
    create_private_directory(service_directory)
    with TemporaryDirectory(dir=service_directory) as raw:
        source = Path(raw) / name
        with source.open("xb") as stream:
            stream.write(content)
        copy = _windows_copy if os.name == "nt" else _posix_copy
        copy(
            source, service_directory / name, len(content),
            hashlib.sha256(content).hexdigest(),
        )
    return _result(name, _verify_service_file(service_directory, name, content))


def verify_service_definition(*, service_directory: Path, **kwargs) -> dict:
    """Reverify the entire staged definition and fresh candidate review, read-only."""
    name, content = _definition(service_directory=service_directory, **kwargs)
    result = _result(name, _verify_service_file(service_directory, name, content))
    result["status"] = "disabled_definition_verified"
    return result


def service_definition_cli(*, verify: bool, **kwargs) -> dict:
    try:
        operation = verify_service_definition if verify else prepare_service_definition
        return operation(**kwargs)
    except (OSError, ValueError, RuntimeLockError, RuntimeSigningError):
        return {
            "ok": False, "status": "service_definition_rejected_or_requires_local_review",
            "registered": False, "activated": False, "activation_ready": False,
        }
