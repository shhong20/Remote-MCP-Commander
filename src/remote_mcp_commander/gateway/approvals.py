from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


@dataclass(frozen=True)
class ApprovalGrant:
    approval_id: str
    secret_hash: str
    agent_id: str
    operation: str
    target: str
    created_at: datetime
    expires_at: datetime


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def upload_create_approval_target(path: str, size: int, sha256: str) -> str:
    canonical = json.dumps([path, size, sha256], ensure_ascii=True, separators=(",", ":"))
    return "upload-sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def replacement_prepare_approval_target(
    path: str, expected_sha256: str, sha256: str, size: int,
) -> str:
    canonical = json.dumps(
        [path, expected_sha256, sha256, size], ensure_ascii=True, separators=(",", ":"),
    )
    return "replacement-prepare-sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def replacement_commit_approval_target(binding_sha256: str) -> str:
    return "replacement-commit-sha256:" + binding_sha256


def directory_intent_approval_target(plan_sha256: str) -> str:
    return "directory-intent-sha256:" + plan_sha256


def launchd_control_target(
    domain: str, label: str, action: str, expected_state: str, expected_pid: int | None,
) -> str:
    import re

    if domain not in {"user", "gui"} or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}", label,
    ) or label.lower().startswith("com.apple."):
        raise ValueError("invalid launchd service target")
    if action == "start":
        if expected_state not in {"waiting", "not_running"} or expected_pid is not None:
            raise ValueError("invalid launchd start observation")
    elif action == "restart":
        if (
            expected_state != "running" or type(expected_pid) is not int
            or not 2 <= expected_pid <= 0x7fffffff
        ):
            raise ValueError("invalid launchd restart observation")
    else:
        raise ValueError("invalid launchd action")
    payload = json.dumps(
        [domain, label, action, expected_state, expected_pid],
        ensure_ascii=True, separators=(",", ":"),
    ).encode("utf-8")
    return "launchd-sha256:" + hashlib.sha256(payload).hexdigest()


def windows_service_control_target(name: str, action: str, expected_state: str) -> str:
    import re

    if not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,256}", name):
        raise ValueError("invalid Windows service name")
    if action not in {"start", "stop", "restart"} or expected_state not in {"running", "stopped"}:
        raise ValueError("invalid Windows SCM approval binding")
    canonical = json.dumps(
        [name.lower(), action, expected_state], ensure_ascii=True, separators=(",", ":"),
    )
    return "windows-scm-sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


class ApprovalError(ValueError):
    pass


class ApprovalStore:
    def __init__(self) -> None:
        self._grants: dict[str, ApprovalGrant] = {}
        self._lock = asyncio.Lock()

    async def issue(
        self,
        *,
        agent_id: str,
        operation: str,
        target: str,
        ttl_s: int,
    ) -> tuple[ApprovalGrant, str]:
        now = datetime.now(UTC)
        approval_id = secrets.token_urlsafe(12)
        secret = secrets.token_urlsafe(32)
        grant = ApprovalGrant(
            approval_id=approval_id,
            secret_hash=_hash_secret(secret),
            agent_id=agent_id,
            operation=operation,
            target=target,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl_s),
        )
        async with self._lock:
            self._purge_expired(now)
            self._grants[approval_id] = grant
        return grant, secret

    async def consume(
        self,
        *,
        approval_id: str,
        secret: str,
        agent_id: str,
        operation: str,
        target: str,
    ) -> ApprovalGrant:
        now = datetime.now(UTC)
        async with self._lock:
            self._purge_expired(now)
            grant = self._grants.get(approval_id)
            if grant is None:
                raise ApprovalError("approval not found or already consumed")
            if not secrets.compare_digest(grant.secret_hash, _hash_secret(secret)):
                raise ApprovalError("approval secret mismatch")
            if grant.agent_id != agent_id:
                raise ApprovalError("approval agent mismatch")
            if grant.operation != operation:
                raise ApprovalError("approval operation mismatch")
            if grant.target != target:
                raise ApprovalError("approval target mismatch")
            self._grants.pop(approval_id, None)
            return grant

    def _purge_expired(self, now: datetime) -> None:
        expired = [key for key, grant in self._grants.items() if grant.expires_at <= now]
        for key in expired:
            self._grants.pop(key, None)
