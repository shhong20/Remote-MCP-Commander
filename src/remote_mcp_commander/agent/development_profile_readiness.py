"""Readiness evidence for fixed version probes; no execution route."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from remote_mcp_commander.agent.development_profile_files import (
    inspect_profile_pytest,
    inspect_profile_python,
    verify_profile_file_binding,
)
from remote_mcp_commander.agent.development_profiles import (
    agent_profile_policy_error,
    load_development_profiles,
)
from remote_mcp_commander.config import Settings


@dataclass(frozen=True)
class VersionProbeReadiness:
    state: str
    snapshot_sha256: str | None = None
    python_minor_hint: str | None = None
    pytest_version_hint: str | None = None


def inspect_version_probe(
    settings: Settings, profile_id: str, tool: str,
) -> VersionProbeReadiness:
    error = agent_profile_policy_error(settings, profile_id, tool)
    if error is not None:
        return VersionProbeReadiness(error)
    try:
        profile = load_development_profiles(settings)[profile_id]
        if tool == "pytest":
            pytest_metadata = inspect_profile_pytest(profile)
            if pytest_metadata.state != "matched_metadata":
                return VersionProbeReadiness("pytest_" + pytest_metadata.state)
            python = pytest_metadata.python
            if python is None:
                return VersionProbeReadiness("python_unverified")
            version = pytest_metadata.versions[0]
        else:
            python = inspect_profile_python(profile)
            version = None
        if python.state != "verified_metadata":
            return VersionProbeReadiness("python_" + python.state)
        binding = verify_profile_file_binding(profile, python)
        if binding != "matched_metadata":
            return VersionProbeReadiness("binding_" + binding)
        # Recheck the declaration after inspection, without using client paths.
        if agent_profile_policy_error(settings, profile_id, tool) is not None:
            return VersionProbeReadiness("profile_policy_changed")
        if load_development_profiles(settings).get(profile_id) != profile:
            return VersionProbeReadiness("profile_policy_changed")
        payload = [
            1, settings.agent_id, profile.profile_id, str(profile.prefix),
            sorted(profile.tools), tool, asdict(python), version,
        ]
        digest = hashlib.sha256(json.dumps(
            payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True,
        ).encode()).hexdigest()
        return VersionProbeReadiness("metadata_ready", digest, python.python_minor, version)
    except (KeyError, ValueError, TypeError, OSError):
        return VersionProbeReadiness("profile_inspection_failed")
