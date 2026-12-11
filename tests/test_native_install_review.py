import hashlib
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from remote_mcp_commander import native_install_review as review
from remote_mcp_commander.runtime_lock import RuntimeLockError


@pytest.mark.skipif(os.name != "posix", reason="POSIX protected record fixture")
def test_create_only_and_reverify(monkeypatch):
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        state = Path(raw) / "review"
        payload = b'{"activated":false}\n'
        monkeypatch.setattr(review, "_review_payload", lambda **kwargs: payload)
        result = review.prepare_installation_review(state_directory=state)
        assert result["ok"] and not result["activation_ready"]
        digest = hashlib.sha256(payload).hexdigest()
        assert result["review_sha256"] == digest
        assert (state / "review.json").stat().st_mode & 0o777 == 0o400
        assert review.verify_installation_review(
            state_directory=state, expected_review_sha256=digest,
        )["status"] == "review_verified"
        with pytest.raises(OSError):
            review.prepare_installation_review(state_directory=state)
        with pytest.raises(RuntimeLockError):
            review.verify_installation_review(
                state_directory=state, expected_review_sha256="0" * 64,
            )
        (state / "unexpected").write_bytes(b"change")
        with pytest.raises(RuntimeLockError):
            review.verify_installation_review(
                state_directory=state, expected_review_sha256=digest,
            )


def test_failed_preflight_leaves_no_record(tmp_path, monkeypatch):
    state = tmp_path / "review"

    def fail(**kwargs):
        raise RuntimeLockError("private detail")

    monkeypatch.setattr(review, "_review_payload", fail)
    result = review.installation_review_cli(verify=False, state_directory=state)
    assert not result["ok"] and not result["activated"]
    assert not state.exists()
    assert "private detail" not in repr(result)


def test_review_binds_manifest_for_service_revalidation(tmp_path, monkeypatch):
    from remote_mcp_commander import native_service_stage as service

    options = {name: tmp_path / name for name in (
        "destination", "runtime_bundle", "package_bundle", "trusted_package_keys",
        "trusted_runtime_keys", "state_directory",
    )}
    options.update(
        credential=tmp_path / "config" / "agent-token", agent_id="fixture",
        gateway_ws="wss://fixture.invalid/ws/agent/fixture",
        expected_inventory_sha256="a" * 64, expected_base_sha256="b" * 64,
        expected_launcher_sha256="c" * 64,
    )
    content = b"disabled fixture"
    monkeypatch.setattr(review, "_check_separation", lambda *args: None)
    monkeypatch.setattr(service, "_check_separation", lambda *args: None)
    monkeypatch.setattr(review, "_read_private_config", lambda path: b"config")
    monkeypatch.setattr(review, "load_native_agent_settings", lambda path: SimpleNamespace(
        agent_id=options["agent_id"], gateway_ws=options["gateway_ws"],
    ))

    def preview(**kwargs):
        return {
            "ok": True, "registered": False, "activated": False, "activation_ready": False,
            "platform": "linux", "definition": content.decode(),
            "definition_sha256": hashlib.sha256(content).hexdigest(),
        }

    monkeypatch.setattr(review, "native_autostart_preview", preview)
    monkeypatch.setattr(service, "native_autostart_preview", preview)

    def preflight(**kwargs):
        digest = kwargs["expected_payload_manifest_sha256"]
        checks = dict.fromkeys((
            "candidate_baseline", "signed_payloads", "credential_storage",
            "gateway_identity", "base_executable_matched", "candidate_launcher_matched",
            "bootstrap_home_matched",
        ), True)
        if digest is not None:
            checks.update(payload_manifest_matched=True, payload_manifest_sha256=digest,
                          payload_files_checked=1)
        if kwargs["require_exact_bootstrap_prefix"]:
            checks.update(prefix_file_coverage_matched=True, prefix_files_checked=1)
        return {
            "ok": True, "inventory_sha256": options["expected_inventory_sha256"],
            "binding_sha256": digest or "e" * 64, "checks": checks,
        }

    monkeypatch.setattr(review, "activation_preflight", preflight)
    manifest_options = {
        "bootstrap_payload_manifest": {"Lib/fixture.py": "d" * 64},
        "expected_payload_manifest_sha256": "f" * 64,
    }
    baseline = review._review_payload(**options)
    approved = review._review_payload(**options, **manifest_options)
    assert "payload_manifest_sha256" not in json.loads(baseline)
    data = json.loads(approved)
    assert data["payload_manifest_sha256"] == "f" * 64
    assert data["payload_files_checked"] == 1
    assert not data["full_distribution_verified"] and not data["activation_ready"]
    digest = hashlib.sha256(approved).hexdigest()

    def verify_evidence(directory, payload):
        assert directory == options["state_directory"]
        if payload != approved:
            raise RuntimeLockError("review evidence mismatch")
        return digest

    monkeypatch.setattr(service, "_verify_evidence", verify_evidence)
    kwargs = dict(options, service_directory=tmp_path / "service",
                  expected_review_sha256=digest)
    assert service._definition(**kwargs, **manifest_options)[1] == content
    with pytest.raises(RuntimeLockError, match="evidence mismatch"):
        service._definition(**kwargs)
    with pytest.raises(RuntimeLockError, match="evidence mismatch"):
        service._definition(**kwargs, **dict(
            manifest_options, expected_payload_manifest_sha256="0" * 64,
        ))
    exact_options = dict(manifest_options, require_exact_bootstrap_prefix=True)
    exact = review._review_payload(**options, **exact_options)
    exact_data = json.loads(exact)
    assert exact_data["require_exact_bootstrap_prefix"]
    assert exact_data["prefix_files_checked"] == 1
    assert not exact_data["full_distribution_verified"]
    assert not exact_data["activation_ready"]
    assert exact != approved

    def verify_exact_evidence(directory, payload):
        assert directory == options["state_directory"]
        if payload != exact:
            raise RuntimeLockError("review evidence mismatch")
        return hashlib.sha256(exact).hexdigest()

    monkeypatch.setattr(service, "_verify_evidence", verify_exact_evidence)
    exact_kwargs = dict(kwargs, expected_review_sha256=hashlib.sha256(exact).hexdigest())
    assert service._definition(**exact_kwargs, **exact_options)[1] == content
    with pytest.raises(RuntimeLockError, match="evidence mismatch"):
        service._definition(**exact_kwargs, **manifest_options)
