from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import warnings
from pathlib import Path
from urllib.parse import urlparse

import httpx

from remote_mcp_commander.agent.credential_store import create_token, require_new_destination
from remote_mcp_commander.config import get_settings
from remote_mcp_commander.protocol import EnrollmentClaimResult


def require_secure_enrollment_url(gateway_url: str) -> None:
    parsed = urlparse(gateway_url)
    loopback_hosts = {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and parsed.hostname in loopback_hosts:
        return
    raise ValueError("remote enrollment requires an HTTPS Gateway URL")


def store_agent_token(path: Path, token: str) -> None:
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(token)
        handle.write("\n")
    os.replace(temp_path, path)
    if os.name != "nt":
        os.chmod(path, 0o600)


async def enroll_agent(
    *,
    gateway_url: str,
    agent_id: str,
    code: str,
    token_path: Path,
    native_storage: bool = False,
) -> Path:
    require_secure_enrollment_url(gateway_url)
    if native_storage:
        parsed = urlparse(gateway_url)
        if (
            not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
        ):
            raise ValueError("native enrollment requires a Gateway origin URL")
        token_path = token_path.expanduser()
        require_new_destination(token_path)
        # Never claim a code before the local preflight. A network success
        # followed by a local failure still requires operator reconciliation.
        async with httpx.AsyncClient(
            base_url=gateway_url, timeout=15.0, trust_env=False, follow_redirects=False,
        ) as client:
            response = await client.post(
                "/api/v1/enrollments/claim", json={"agent_id": agent_id, "code": code},
            )
        if not response.is_success:
            raise RuntimeError("native Gateway enrollment failed")
        try:
            result = EnrollmentClaimResult.model_validate(response.json())
            if result.agent_id != agent_id:
                raise ValueError("identity mismatch")
            create_token(token_path, result.agent_token)
        except (OSError, ValueError):
            raise RuntimeError(
                "native enrollment result requires local review; do not retry the code"
            ) from None
        return token_path
    async with httpx.AsyncClient(base_url=gateway_url, timeout=15.0) as client:
        response = await client.post(
            "/api/v1/enrollments/claim",
            json={"agent_id": agent_id, "code": code},
        )
    if response.is_error:
        try:
            detail = str(response.json().get("detail", "enrollment failed"))
        except ValueError:
            detail = "enrollment failed"
        raise RuntimeError(f"Gateway enrollment failed ({response.status_code}): {detail}")

    result = EnrollmentClaimResult.model_validate(response.json())
    store_agent_token(token_path, result.agent_token)
    return token_path.expanduser()


def run() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Enroll a Remote MCP Commander Agent")
    parser.add_argument(
        "--code", required=not settings.native_credential_storage_enabled,
        help="one-time pairing code (legacy storage only; native mode prompts)",
    )
    parser.add_argument("--agent-id", default=settings.agent_id)
    parser.add_argument("--gateway", default=settings.gateway_http)
    parser.add_argument("--token-file", default=str(settings.agent_token_path))
    args = parser.parse_args()
    if settings.native_credential_storage_enabled:
        if args.code is not None or settings.agent_token:
            parser.error("native enrollment requires an interactive code and file-only storage")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                code = getpass.getpass("One-time pairing code: ")
            except (getpass.GetPassWarning, EOFError):
                parser.error("a secure interactive terminal is required")
    else:
        code = args.code

    path = asyncio.run(
        enroll_agent(
            gateway_url=args.gateway,
            agent_id=args.agent_id,
            code=code,
            token_path=Path(args.token_file),
            native_storage=settings.native_credential_storage_enabled,
        )
    )
    print(f"Enrolled {args.agent_id}; credential stored at {path}")


if __name__ == "__main__":
    run()
