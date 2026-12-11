"""Local approval binding contract; not registered as a live operation."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from remote_mcp_commander.agent.development_profiles import PROFILE_ID, PROFILE_TOOLS
from remote_mcp_commander.agent.env_policy import merge_command_env
from remote_mcp_commander.gateway.development_profile_policy import AGENT_ID

PROFILE_APPROVAL_OPERATION = "development.profile.execute"
DIGEST = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class ProfileApprovalBinding:
    agent_id: str
    profile_id: str
    tool: str
    snapshot_sha256: str
    args: tuple[str, ...]
    cwd: str | None
    env: tuple[tuple[str, str], ...]
    timeout_ms: int

    def __post_init__(self):
        if (
            AGENT_ID.fullmatch(self.agent_id) is None
            or PROFILE_ID.fullmatch(self.profile_id) is None
            or self.tool not in PROFILE_TOOLS
            or DIGEST.fullmatch(self.snapshot_sha256) is None
        ):
            raise ValueError("invalid profile approval identity")
        if (
            type(self.args) is not tuple or len(self.args) > 63
            or any(not isinstance(a, str) or len(a) > 4096 or "\x00" in a for a in self.args)
        ):
            raise ValueError("invalid profile approval arguments")
        if self.cwd is not None and (
            not isinstance(self.cwd, str) or not self.cwd or len(self.cwd) > 4096
            or "\x00" in self.cwd
        ):
            raise ValueError("invalid profile approval cwd")
        if type(self.timeout_ms) is not int or not 100 <= self.timeout_ms <= 60000:
            raise ValueError("invalid profile approval timeout")
        if type(self.env) is not tuple or any(
            type(item) is not tuple or len(item) != 2
            or not all(isinstance(v, str) for v in item) for item in self.env
        ):
            raise ValueError("invalid profile approval environment")
        overrides = dict(self.env)
        if len(overrides) != len(self.env):
            raise ValueError("duplicate profile approval environment key")
        merge_command_env({}, overrides, personal_mode=True)

    def target(self) -> str:
        payload = [
            1, self.agent_id, self.profile_id, self.tool, self.snapshot_sha256,
            self.args, self.cwd, sorted(self.env), self.timeout_ms,
        ]
        canonical = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
        return "development-profile-sha256:" + hashlib.sha256(canonical.encode()).hexdigest()

    def audit_fields(self) -> dict:
        """Allowlisted projection; no argument, cwd, env value, or secret logging."""
        return {
            "agent_id": self.agent_id,
            "profile_id": self.profile_id,
            "tool": self.tool,
            "operation": PROFILE_APPROVAL_OPERATION,
            "target": self.target(),
            "argc": len(self.args),
            "cwd_specified": self.cwd is not None,
            "env_count": len(self.env),
            "timeout_ms": self.timeout_ms,
        }
