"""Read-only profile evidence handler; no executable is launched."""
from __future__ import annotations

import os

from remote_mcp_commander.agent.development_profile_compatibility import (
    existing_executor_compatibility,
)
from remote_mcp_commander.agent.development_profile_readiness import inspect_version_probe
from remote_mcp_commander.agent.development_profiles import load_development_profiles
from remote_mcp_commander.config import Settings
from remote_mcp_commander.protocol import ProfileReadinessRequest, ProfileReadinessResult


def readiness_enabled(settings: Settings) -> bool:
    if not settings.development_profile_readiness_enabled or not settings.personal_mode:
        return False
    if os.name != "posix" or not hasattr(os, "O_PATH"):
        return False
    try:
        return bool(load_development_profiles(settings))
    except (ValueError, TypeError):
        return False


def handle_profile_readiness(
    request: ProfileReadinessRequest, settings: Settings,
) -> ProfileReadinessResult:
    fields = request.model_dump(include={"request_id", "agent_id", "profile_id", "tool"})
    if request.agent_id != settings.agent_id or not readiness_enabled(settings):
        return ProfileReadinessResult(**fields, state="denied")
    observed = inspect_version_probe(settings, request.profile_id, request.tool)
    if observed.state == "metadata_ready":
        compatibility = existing_executor_compatibility(
            settings, request.profile_id, request.tool,
        )
        lookup = {
            "existing_profile_match": "match",
            "existing_profile_unresolved": "unresolved",
            "existing_profile_mismatch": "mismatch",
            "existing_profile_changed": "changed",
            "existing_profile_unavailable": "unavailable",
        }.get(compatibility, "unavailable")
        if not readiness_enabled(settings) or (
            inspect_version_probe(settings, request.profile_id, request.tool) != observed
        ):
            return ProfileReadinessResult(**fields, state="not_ready")
        return ProfileReadinessResult(
            **fields, state="metadata_ready", snapshot_sha256=observed.snapshot_sha256,
            python_lookup=lookup,
        )
    state = "denied" if observed.state.startswith("profile_") else "not_ready"
    return ProfileReadinessResult(**fields, state=state)
