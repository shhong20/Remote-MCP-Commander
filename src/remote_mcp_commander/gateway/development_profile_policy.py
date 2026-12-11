"""Policy-only checks for declared development profiles.

No command dispatch, executable resolution or approval is performed here.
"""
from __future__ import annotations

import json
import re

from remote_mcp_commander.agent.development_profiles import (
    MAX_PROFILES,
    PROFILE_ID,
    PROFILE_TOOLS,
    _unique_object,
)
from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import validate_generic_argv

AGENT_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
MAX_AGENTS = 64


def _gateway_profiles(settings: Settings) -> dict[str, dict[str, frozenset[str]]]:
    raw = settings.development_execution_gateway_profiles_json
    if len(raw.encode("utf-8")) > 65536:
        raise ValueError("gateway profile configuration too large")
    data = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(data, dict) or len(data) > MAX_AGENTS:
        raise ValueError("invalid gateway profile configuration")
    result = {}
    for agent, profiles in data.items():
        if AGENT_ID.fullmatch(agent) is None:
            raise ValueError("invalid gateway profile agent")
        if not isinstance(profiles, dict) or len(profiles) > MAX_PROFILES:
            raise ValueError("invalid gateway profiles")
        entries = {}
        for name, tools in profiles.items():
            if PROFILE_ID.fullmatch(name) is None:
                raise ValueError("invalid gateway profile id")
            if (not isinstance(tools, list) or not tools or len(tools) > 2
                    or not all(isinstance(t, str) and t in PROFILE_TOOLS for t in tools)
                    or len(set(tools)) != len(tools)):
                raise ValueError("invalid gateway profile tools")
            entries[name] = frozenset(tools)
        result[agent] = entries
    return result


def gateway_profile_policy_error(
    settings: Settings, agent_id: str, profile_id: str, tool: str,
) -> str | None:
    """Check the Gateway's independent declarations and existing tool policy."""
    if not settings.personal_mode:
        return "profile_mode_denied"
    if (AGENT_ID.fullmatch(agent_id) is None or PROFILE_ID.fullmatch(profile_id) is None
            or tool not in PROFILE_TOOLS):
        return "profile_invalid_identity"
    try:
        allowed = _gateway_profiles(settings).get(agent_id, {}).get(profile_id, frozenset())
        required = {tool, "python"}
        if tool not in allowed:
            return "profile_not_registered"
        if not required <= settings.executable_allowlist:
            return "profile_tool_denied"
        if any(validate_generic_argv(
            [t], mode=settings.operation_mode, personal_allowlist=settings.executable_allowlist,
        ) is not None for t in required):
            return "profile_tool_denied"
        agent_policy = settings.agent_policies.get(agent_id)
        if agent_policy is not None and not required <= agent_policy:
            return "profile_tool_denied"
    except (ValueError, TypeError):
        return "profile_invalid_configuration"
    return None
