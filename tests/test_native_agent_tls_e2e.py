"""Real TLS, native credential read, Gateway authentication and Ping E2E."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import secrets
import socket
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from remote_mcp_commander import native_agent_handshake as diagnostic
from remote_mcp_commander.agent.credential_store import create_token
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.native_agent_foreground import run_foreground_check
from remote_mcp_commander.native_agent_launch import IsolatedAgentSettings


def _tls_fixture(root: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Commander CI loopback")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert = root / "fixture-cert.pem"
    private = root / "fixture-key.pem"
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    if os.name == "posix":
        private.chmod(0o600)
    return cert, private


async def _until(predicate):
    async with asyncio.timeout(10):
        while not predicate():
            await asyncio.sleep(0.02)


async def _exercise(root: Path, config: Path, write_config, monkeypatch):
    cert, private = _tls_fixture(root)
    agent_id = "native-ci-" + secrets.token_hex(8)
    token = secrets.token_hex(32)
    control = secrets.token_hex(32)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        port = listener.getsockname()[1]
        origin = f"https://127.0.0.1:{port}"
        ws = f"wss://127.0.0.1:{port}/ws/agent/{agent_id}"
        write_config(config, json.dumps({
            "schema_version": 1, "agent_id": agent_id, "gateway_ws": ws,
        }).encode())
        # Initially wrong token; native storage uses create-only semantics.
        create_token(config.parent / "agent-token", secrets.token_hex(32))
        settings = IsolatedAgentSettings(
            agent_tokens_json=json.dumps({agent_id: token}), control_token=control,
            registry_path=str(root / "registry.json"), audit_path=str(root / "audit.jsonl"),
            request_timeout_s=5,
        )
        settings.validate_gateway_security()
        original = gateway.get_settings
        monkeypatch.setattr(gateway, "get_settings", lambda: settings)
        monkeypatch.setitem(gateway.app.dependency_overrides, original, lambda: settings)
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        # Test-only trust anchor injection: real SSL verification remains enabled.
        monkeypatch.setattr(diagnostic.certifi, "where", lambda: str(cert))
        server = uvicorn.Server(uvicorn.Config(
            gateway.app, host="127.0.0.1", port=port, log_level="warning",
            access_log=False, timeout_graceful_shutdown=5,
            ssl_certfile=str(cert), ssl_keyfile=str(private),
        ))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        client_task = None
        try:
            await _until(lambda: server.started)
            denied = await diagnostic.check_native_agent_handshake(config)
            assert not denied["ok"] and agent_id not in gateway.connections
            # Only the disposable test credential is replaced.
            (config.parent / "agent-token").unlink()
            create_token(config.parent / "agent-token", token)
            client_task = asyncio.create_task(diagnostic.check_native_agent_handshake(config))
            await _until(lambda: agent_id in gateway.connections)
            connection = gateway.connections[agent_id]
            assert connection.capabilities == []
            assert connection.protocol_version is not None
            async with httpx.AsyncClient(
                base_url=origin, verify=str(cert), trust_env=False, timeout=8,
                headers={"Authorization": f"Bearer {control}"},
            ) as http:
                reply = await http.post(f"/api/v1/agents/{agent_id}/ping")
                assert reply.status_code == 200
                assert reply.json()["agent_id"] == agent_id
            result = await asyncio.wait_for(client_task, 10)
            assert result == {"ok": True, "handshake_verified": True, "activated": False}
            await _until(lambda: agent_id not in gateway.connections)
            # Same protected configuration, real Agent hello and health handler.
            client_task = asyncio.create_task(run_foreground_check(config))
            await _until(lambda: agent_id in gateway.connections)
            assert set(gateway.connections[agent_id].capabilities) == {
                "device.ping", "diagnostics.system_health",
            }
            async with httpx.AsyncClient(
                base_url=origin, verify=str(cert), trust_env=False, timeout=8,
                headers={"Authorization": f"Bearer {control}"},
            ) as http:
                ping = await http.post(f"/api/v1/agents/{agent_id}/ping")
                assert ping.status_code == 200
                health = await http.post(f"/api/v1/agents/{agent_id}/diagnostics/health")
                assert health.status_code == 200
                assert health.json()["request_id"]
            assert await asyncio.wait_for(client_task, 10) == {
                "ok": True, "foreground_verified": True, "activated": False,
            }
            await _until(lambda: agent_id not in gateway.connections)
            # Real TLS failure with an unrelated trust store.
            other = root / "unrelated"
            other.mkdir()
            unrelated, _ = _tls_fixture(other)
            monkeypatch.setattr(diagnostic.certifi, "where", lambda: str(unrelated))
            rejected = await diagnostic.check_native_agent_handshake(config)
            assert not rejected["ok"] and agent_id not in gateway.connections
        finally:
            if client_task is not None and not client_task.done():
                client_task.cancel()
                await asyncio.gather(client_task, return_exceptions=True)
            server.should_exit = True
            await asyncio.wait_for(task, 15)


@pytest.mark.skipif(os.name != "posix", reason="POSIX protected configuration fixture")
@pytest.mark.asyncio
async def test_native_posix_tls_gateway_handshake(monkeypatch):
    if os.getuid() == 0:
        pytest.skip("ordinary user required")
    with tempfile.TemporaryDirectory(dir=Path.home()) as raw:
        root = Path(raw)
        config_dir = root / "config"
        config_dir.mkdir(mode=0o700)

        def write_config(path, data):
            path.write_bytes(data)
            path.chmod(0o600)

        await _exercise(root, config_dir / "agent.json", write_config, monkeypatch)
