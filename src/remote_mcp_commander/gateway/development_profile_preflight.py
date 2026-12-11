"""In-process approval and audit preflight contract, without command dispatch."""
from __future__ import annotations

from remote_mcp_commander.agent.development_profile_readiness import VersionProbeReadiness
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway.approvals import ApprovalError, ApprovalStore
from remote_mcp_commander.gateway.audit import audit_required
from remote_mcp_commander.gateway.development_profile_approval import (
    PROFILE_APPROVAL_OPERATION,
    ProfileApprovalBinding,
)
from remote_mcp_commander.gateway.development_profile_policy import gateway_profile_policy_error

FIXED_VERSION_ARGS = {
    "python": ("-I", "--version"),
    "pytest": ("-I", "-m", "pytest", "--version"),
}


async def check_version_probe_approval(
    settings: Settings,
    binding: ProfileApprovalBinding,
    observed: VersionProbeReadiness,
    *,
    store: ApprovalStore,
    approval_id: str | None,
    approval_secret: str | None,
) -> str:
    """Check synthetic/local evidence, consume one-use grant, require audit.

    Not an HTTP or MCP endpoint. The observation must come from a trusted
    Agent, never a client-supplied readiness result. No process is launched.
    A successful result is a preflight observation, not execution authority.
    """
    error = gateway_profile_policy_error(
        settings, binding.agent_id, binding.profile_id, binding.tool,
    )
    if error is not None:
        return error
    if (
        binding.args != FIXED_VERSION_ARGS.get(binding.tool)
        or binding.cwd is not None or binding.env
        or binding.timeout_ms > min(5000, int(settings.exec_timeout_s * 1000))
    ):
        return "profile_context_denied"
    if (
        observed.state != "metadata_ready"
        or observed.snapshot_sha256 != binding.snapshot_sha256
    ):
        return "profile_evidence_stale"
    if not approval_id or not approval_secret:
        return "profile_approval_required"
    try:
        grant = await store.consume(
            approval_id=approval_id, secret=approval_secret,
            agent_id=binding.agent_id, operation=PROFILE_APPROVAL_OPERATION,
            target=binding.target(),
        )
    except ApprovalError:
        return "profile_approval_denied"
    try:
        audit_required(
            "development_profile_preflight_checked",
            approval_id=grant.approval_id, **binding.audit_fields(),
        )
    except (OSError, RuntimeError):
        return "profile_audit_failed"
    return "preflight_checked"
