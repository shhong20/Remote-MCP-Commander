"""Operator-configured development profile declarations; no execution authority."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import validate_generic_argv

MAX_PROFILES = 16
PROFILE_ID = re.compile(r"[a-z][a-z0-9_-]{0,47}")
PROFILE_TOOLS = frozenset({"python", "pytest"})


@dataclass(frozen=True)
class DevelopmentExecutionProfile:
    profile_id: str
    prefix: Path
    tools: frozenset[str]


def _prefix(value: object) -> Path:
    if not isinstance(value, str) or not value or len(value) > 4096 or "\x00" in value:
        raise ValueError("invalid development profile prefix")
    p = Path(value)
    if not p.is_absolute() or p.anchor != "/" or p == p.parent or ".." in p.parts:
        raise ValueError("invalid development profile prefix")
    return p


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate development profile setting")
        result[key] = value
    return result


def load_development_profiles(settings: Settings) -> dict[str, DevelopmentExecutionProfile]:
    """Validate local declarations only; inventory never becomes a registration."""
    if not settings.personal_mode or os.name != "posix":
        return {}
    raw = settings.development_execution_profiles_json
    if len(raw.encode("utf-8")) > 65536:
        raise ValueError("development profile configuration exceeds size limit")
    data = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(data, dict) or len(data) > MAX_PROFILES:
        raise ValueError("invalid development profile configuration")
    if not data:
        return {}
    allowed = json.loads(settings.allowed_roots_json)
    if not isinstance(allowed, list) or not allowed:
        raise ValueError("development profiles require explicit allowed roots")
    boundaries = [_prefix(path) for path in allowed]
    profiles = {}
    for key, value in data.items():
        if PROFILE_ID.fullmatch(key) is None:
            raise ValueError("invalid development profile id")
        if not isinstance(value, dict) or set(value) != {"prefix", "tools"}:
            raise ValueError("invalid development profile fields")
        prefix = _prefix(value["prefix"])
        if not any(prefix.is_relative_to(root) for root in boundaries):
            raise ValueError("development profile outside explicit allowed roots")
        tools = value["tools"]
        if (not isinstance(tools, list) or not tools or len(tools) > 2
                or not all(isinstance(tool, str) and tool in PROFILE_TOOLS for tool in tools)
                or len(set(tools)) != len(tools)):
            raise ValueError("invalid development profile tools")
        required = set(tools) | {"python"}
        if not required <= settings.executable_allowlist:
            raise ValueError("development profile tool not allowed")
        if any(validate_generic_argv(
            [tool], mode=settings.operation_mode, personal_allowlist=settings.executable_allowlist,
        ) is not None for tool in required):
            raise ValueError("development profile tool rejected by policy")
        profiles[key] = DevelopmentExecutionProfile(key, prefix, frozenset(tools))
    return profiles


def agent_profile_policy_error(
    settings: Settings, profile_id: str, tool: str,
) -> str | None:
    """Check local declarations independently of Gateway decisions."""
    if not settings.personal_mode or os.name != "posix":
        return "profile_mode_denied"
    if PROFILE_ID.fullmatch(profile_id) is None or tool not in PROFILE_TOOLS:
        return "profile_invalid_identity"
    try:
        profiles = load_development_profiles(settings)
        profile = profiles.get(profile_id)
        if profile is None or tool not in profile.tools:
            return "profile_not_registered"
        required = {tool, "python"}
        if not required <= settings.executable_allowlist:
            return "profile_tool_denied"
        if any(validate_generic_argv(
            [t], mode=settings.operation_mode, personal_allowlist=settings.executable_allowlist,
        ) is not None for t in required):
            return "profile_tool_denied"
        policy = settings.agent_policies.get(settings.agent_id)
        if policy is not None and not required <= policy:
            return "profile_tool_denied"
    except (ValueError, TypeError):
        return "profile_invalid_configuration"
    return None
