import json
import os
from dataclasses import replace

import pytest

from remote_mcp_commander.agent.development_profile_readiness import inspect_version_probe
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import audit as journal
from remote_mcp_commander.gateway.approvals import ApprovalStore
from remote_mcp_commander.gateway.development_profile_approval import (
    PROFILE_APPROVAL_OPERATION,
    ProfileApprovalBinding,
)
from remote_mcp_commander.gateway.development_profile_preflight import (
    FIXED_VERSION_ARGS,
    check_version_probe_approval,
)

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "O_PATH"), reason="Linux metadata",
)


@pytest.fixture
def scenario(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "env"
    (root / "bin").mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    p = root / "bin/python"
    p.write_bytes(b"inert fixture")
    p.chmod(0o700)
    agent = Settings(
        _env_file=None, agent_id="fixture", operation_mode="personal",
        allowed_roots_json=json.dumps([str(root)]),
        development_execution_profiles_json=json.dumps({
            "research": {"prefix": str(root), "tools": ["python"]},
        }),
    )
    gateway = Settings(
        _env_file=None, operation_mode="personal",
        development_execution_gateway_profiles_json='{"fixture":{"research":["python"]}}',
    )
    observed = inspect_version_probe(agent, "research", "python")
    assert observed.state == "metadata_ready"
    binding = ProfileApprovalBinding(
        "fixture", "research", "python", observed.snapshot_sha256,
        FIXED_VERSION_ARGS["python"], None, (), 1000,
    )
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(journal, "_journal", None)
    journal.configure_audit(path)
    return agent, gateway, binding, path, p


async def grant_for(binding):
    store = ApprovalStore()
    grant, secret = await store.issue(
        agent_id=binding.agent_id, operation=PROFILE_APPROVAL_OPERATION,
        target=binding.target(), ttl_s=60,
    )
    return dict(store=store, approval_id=grant.approval_id, approval_secret=secret)


async def preflight(scenario, credentials, binding=None):
    agent, gateway, original, _, _ = scenario
    return await check_version_probe_approval(
        gateway, binding or original, inspect_version_probe(agent, "research", "python"),
        **credentials,
    )


@pytest.mark.asyncio
async def test_exact_grant_and_persistent_audit(scenario):
    credentials = await grant_for(scenario[2])
    assert await preflight(scenario, credentials) == "preflight_checked"
    assert await preflight(scenario, credentials) == "profile_approval_denied"
    log = scenario[3].read_text()
    assert "development_profile_preflight_checked" in log
    assert credentials["approval_secret"] not in log
    assert "--version" not in log


@pytest.mark.asyncio
async def test_changed_file_rejects_grant(scenario):
    credentials = await grant_for(scenario[2])
    scenario[4].write_bytes(b"changed fixture")
    assert await preflight(scenario, credentials) == "profile_evidence_stale"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [{"args": ("-V",)}, {"cwd": "/tmp"}, {"timeout_ms": 6000}])
async def test_nonfixed_context_rejected(scenario, change):
    binding = replace(scenario[2], **change)
    assert await preflight(scenario, await grant_for(binding), binding) == "profile_context_denied"


@pytest.mark.asyncio
async def test_audit_failure(scenario, monkeypatch):
    credentials = await grant_for(scenario[2])
    monkeypatch.setattr(journal, "_journal", None)
    assert await preflight(scenario, credentials) == "profile_audit_failed"
    assert await preflight(scenario, credentials) == "profile_approval_denied"


@pytest.mark.asyncio
async def test_no_approval(scenario):
    assert await preflight(scenario, dict(
        store=ApprovalStore(), approval_id=None, approval_secret=None,
    )) == "profile_approval_required"


@pytest.mark.asyncio
async def test_revoked_gateway_permission(scenario):
    credentials = await grant_for(scenario[2])
    scenario[1].development_execution_gateway_profiles_json = "{}"
    assert await preflight(scenario, credentials) == "profile_not_registered"


@pytest.mark.asyncio
async def test_nonfixed_environment_denied(scenario):
    binding = replace(scenario[2], env=(("CI", "1"),))
    assert await preflight(
        scenario, await grant_for(binding), binding,
    ) == "profile_context_denied"
