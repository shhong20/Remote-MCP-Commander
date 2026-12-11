"""Check whether the existing generic resolver already selects a declared environment.

This diagnostic never changes the search path or grants execution authority.
"""
from __future__ import annotations

from pathlib import Path

from remote_mcp_commander.agent.development_profile_files import (
    FileIdentity,
    inspect_profile_python,
    revalidate_profile_python,
)
from remote_mcp_commander.agent.development_profile_readiness import inspect_version_probe
from remote_mcp_commander.agent.development_profiles import load_development_profiles
from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import resolve_generic_executable


def existing_executor_compatibility(
    settings: Settings, profile_id: str, tool: str,
) -> str:
    """Report compatibility with current trusted lookup, without running a command."""
    ready = inspect_version_probe(settings, profile_id, tool)
    if ready.state != "metadata_ready":
        return ready.state
    try:
        profile = load_development_profiles(settings)[profile_id]
        snapshot = inspect_profile_python(profile)
        if snapshot.state != "verified_metadata":
            return "profile_unverified"
        resolved = resolve_generic_executable(
            "python", search_path=settings.command_search_path,
        )
        if resolved is None:
            return "existing_profile_unresolved"
        # An inode match alone cannot establish the interpreter's prefix.
        if Path(resolved) != profile.prefix / "bin" / "python":
            return "existing_profile_mismatch"
        if FileIdentity.from_stat(Path(resolved).stat()) != snapshot.target:
            return "existing_profile_changed"
        if not revalidate_profile_python(profile, snapshot):
            return "existing_profile_changed"
        if inspect_version_probe(settings, profile_id, tool) != ready:
            return "existing_profile_changed"
        return "existing_profile_match"
    except (KeyError, ValueError, TypeError, OSError):
        return "existing_profile_unavailable"
