import json
import os

import pytest

from remote_mcp_commander.agent.development_profiles import agent_profile_policy_error
from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway.development_profile_policy import gateway_profile_policy_error


def config(root, **overrides):
    values = {
        "_env_file": None,
        "agent_id": "fixture",
        "operation_mode": "personal",
        "allowed_roots_json": json.dumps([str(root)]),
        "development_execution_profiles_json": json.dumps({
            "research": {"prefix": str(root), "tools": ["python", "pytest"]},
        }),
        "development_execution_gateway_profiles_json": json.dumps({
            "fixture": {"research": ["python", "pytest"]},
        }),
    }
    return Settings(**(values | overrides))


def gateway(s, tool="pytest"):
    return gateway_profile_policy_error(s, "fixture", "research", tool)


def agent(s, tool="pytest"):
    return agent_profile_policy_error(s, "research", tool)


def test_gateway_explicit_permission(tmp_path):
    assert gateway(config(tmp_path)) is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX profile policy")
def test_independent_registration(tmp_path):
    s = config(tmp_path, development_execution_gateway_profiles_json="{}")
    assert gateway(s) == "profile_not_registered"
    assert agent(s) is None
    s = config(tmp_path, development_execution_profiles_json="{}")
    assert gateway(s) is None
    assert agent(s) == "profile_not_registered"


@pytest.mark.parametrize("raw", [
    '{"fixture":{"research":["bash"]}}',
    '{"fixture":{"research":["python","python"]}}',
    '{"fixture":{"research":["python"],"research":["pytest"]}}',
    '{"fixture":{"../research":["python"]}}',
    '{"fixture":{"research":{"path":"/tmp/python"}}}',
])
def test_invalid_gateway_declarations(tmp_path, raw):
    assert gateway(config(
        tmp_path, development_execution_gateway_profiles_json=raw,
    )) == "profile_invalid_configuration"


def test_no_cross_agent_permission(tmp_path):
    assert gateway_profile_policy_error(
        config(tmp_path), "other", "research", "pytest",
    ) == "profile_not_registered"


def test_hardened_denies_both(tmp_path):
    s = config(tmp_path, operation_mode="hardened")
    assert gateway(s) == agent(s) == "profile_mode_denied"


@pytest.mark.parametrize("allowed", [["python"], ["pytest"], ["echo"]])
def test_existing_agent_policy_required(tmp_path, allowed):
    s = config(tmp_path, agent_policies_json=json.dumps({"fixture": allowed}))
    assert gateway(s) == "profile_tool_denied"
    if os.name == "posix":
        assert agent(s) == "profile_tool_denied"


def test_invalid_request_identity(tmp_path):
    s = config(tmp_path)
    assert gateway_profile_policy_error(s, "fixture", "../research", "pytest") == (
        "profile_invalid_identity"
    )
    assert gateway(s, "/usr/bin/python") == "profile_invalid_identity"


def test_profile_tool_scope(tmp_path):
    s = config(tmp_path, development_execution_gateway_profiles_json=json.dumps({
        "fixture": {"research": ["python"]},
    }))
    assert gateway(s, "python") is None
    assert gateway(s) == "profile_not_registered"
