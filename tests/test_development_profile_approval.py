from dataclasses import replace

import pytest

from remote_mcp_commander.gateway.approvals import ApprovalError, ApprovalStore
from remote_mcp_commander.gateway.development_profile_approval import (
    PROFILE_APPROVAL_OPERATION,
    ProfileApprovalBinding,
)


@pytest.fixture
def binding():
    return ProfileApprovalBinding(
        "fixture", "research", "python", "a" * 64, ("--version",),
        "/fixture", (("CI", "private-fixture"), ("LANG", "C")), 1000,
    )


@pytest.mark.parametrize("change", [
    {"agent_id": "other"},
    {"profile_id": "other"},
    {"tool": "pytest"},
    {"snapshot_sha256": "b" * 64},
    {"args": ("-V",)},
    {"cwd": "/other"},
    {"env": (("CI", "changed"), ("LANG", "C"))},
    {"timeout_ms": 2000},
])
def test_each_field_bound(binding, change):
    assert replace(binding, **change).target() != binding.target()


def test_environment_order_canonical(binding):
    assert replace(binding, env=tuple(reversed(binding.env))).target() == binding.target()


def test_audit_projection(binding):
    fields = binding.audit_fields()
    assert fields["target"] == binding.target()
    assert "private-fixture" not in str(fields)
    assert "--version" not in str(fields)
    assert "/fixture" not in str(fields)
    assert "snapshot_sha256" not in fields


@pytest.mark.parametrize("change", [
    {"profile_id": "../research"},
    {"tool": "bash"},
    {"snapshot_sha256": "invalid"},
    {"args": ("a\x00b",)},
    {"timeout_ms": 0},
    {"env": (("CI", "1"), ("CI", "2"))},
    {"env": (("COMMANDER_AGENT_TOKEN", "fixture"),)},
])
def test_invalid_binding(binding, change):
    with pytest.raises((ValueError, PermissionError)):
        replace(binding, **change)


@pytest.mark.asyncio
async def test_existing_store_one_use_and_exact_binding(binding):
    store = ApprovalStore()
    grant, secret = await store.issue(
        agent_id=binding.agent_id, operation=PROFILE_APPROVAL_OPERATION,
        target=binding.target(), ttl_s=60,
    )
    values = dict(approval_id=grant.approval_id, secret=secret,
                  agent_id=binding.agent_id, operation=PROFILE_APPROVAL_OPERATION)
    with pytest.raises(ApprovalError, match="target mismatch"):
        await store.consume(**values, target=replace(binding, tool="pytest").target())
    await store.consume(**values, target=binding.target())
    with pytest.raises(ApprovalError, match="consumed"):
        await store.consume(**values, target=binding.target())


@pytest.mark.asyncio
async def test_existing_other_operation_not_reusable(binding):
    store = ApprovalStore()
    grant, secret = await store.issue(
        agent_id=binding.agent_id, operation="pty.start", target=binding.target(), ttl_s=60,
    )
    with pytest.raises(ApprovalError, match="operation mismatch"):
        await store.consume(
            approval_id=grant.approval_id, secret=secret, agent_id=binding.agent_id,
            operation=PROFILE_APPROVAL_OPERATION, target=binding.target(),
        )
