from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import re
import secrets
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from time import perf_counter
from typing import Annotated

import uvicorn
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
)

from remote_mcp_commander import __version__
from remote_mcp_commander.agent.windows_conpty_policy import validate_windows_conpty_profile
from remote_mcp_commander.config import Settings, apply_operator_overrides, get_settings
from remote_mcp_commander.gateway.approvals import (
    ApprovalError,
    ApprovalStore,
    directory_intent_approval_target,
    launchd_control_target,
    replacement_commit_approval_target,
    replacement_prepare_approval_target,
    upload_create_approval_target,
    windows_service_control_target,
)
from remote_mcp_commander.gateway.audit import (
    audit,
    audit_required,
    configure_audit,
    current_journal,
)
from remote_mcp_commander.gateway.development_profile_policy import gateway_profile_policy_error
from remote_mcp_commander.gateway.registry import DeviceRegistry
from remote_mcp_commander.gateway.text_edit import MAX_EDIT_BYTES, exact_edit_proposal
from remote_mcp_commander.operator_config import (
    OPERATOR_MUTABLE_FIELDS,
    normalize_operator_overrides,
    read_operator_overrides,
    write_operator_overrides,
)
from remote_mcp_commander.policy import (
    pty_approval_target,
    validate_generic_argv,
    validate_pty_argv,
)
from remote_mcp_commander.protocol import (
    PROTOCOL_MAX_SUPPORTED,
    PROTOCOL_MIN_SUPPORTED,
    SESSION_ID_PATTERN,
    AcceleratorStatusRequest,
    AcceleratorStatusResult,
    AgentHello,
    AgentInfo,
    AgentList,
    ApprovalCreateBody,
    ApprovalTicket,
    ApprovedTextCreateBody,
    ArchiveCreateBody,
    ArchiveCreateRequest,
    ArchiveCreateResult,
    ArchiveExtractBody,
    ArchiveExtractRequest,
    ArchiveExtractResult,
    ArchiveInspectBody,
    ArchiveInspectRequest,
    ArchiveInspectResult,
    AuditQueryResult,
    AuditVerificationResult,
    BinaryReadBody,
    BinaryReadRequest,
    BinaryReadResult,
    BinaryWriteBody,
    BinaryWriteRequest,
    BinaryWriteResult,
    CommandDiscoveryRequest,
    CommandDiscoveryResult,
    CommandRequest,
    CommandResult,
    CommandSessionCancelRequest,
    CommandSessionDiscardRequest,
    CommandSessionDiscardResult,
    CommandSessionInputBody,
    CommandSessionInputRequest,
    CommandSessionInputResult,
    CommandSessionLineOutput,
    CommandSessionLineOutputBody,
    CommandSessionLineOutputRequest,
    CommandSessionOutput,
    CommandSessionOutputBody,
    CommandSessionOutputRequest,
    CommandSessionSnapshot,
    CommandSessionStartBody,
    CommandSessionStartRequest,
    CommandSessionStatusRequest,
    CommandSessionStdinCloseRequest,
    CommandSessionStdinCloseResult,
    DirectoryListBody,
    DirectoryListRequest,
    DirectoryListResult,
    DirectoryTreeBody,
    DirectoryTreeRequest,
    DirectoryTreeResult,
    DocumentEditResult,
    DocumentPreviewBody,
    DocumentPreviewRequest,
    DocumentPreviewResult,
    DocxTextReplaceBody,
    DocxTextReplaceRequest,
    DownloadChunkBody,
    DownloadChunkRequest,
    DownloadChunkResult,
    DownloadStartBody,
    DownloadStartRequest,
    DownloadStartResult,
    EnrollmentClaimBody,
    EnrollmentClaimResult,
    EnrollmentCreateBody,
    EnrollmentTicket,
    ExactTextEditBody,
    ExactTextEditPrepareBody,
    ExactTextEditPreview,
    ExecuteBody,
    FileAppendBody,
    FileAppendRequest,
    FileAppendResult,
    FileEditBody,
    FileEditRequest,
    FileEditResult,
    FileInfoBody,
    FileInfoRequest,
    FileInfoResult,
    FileLineReadBody,
    FileLineReadRequest,
    FileLineReadResult,
    FileReadBody,
    FileReadManyBody,
    FileReadManyRequest,
    FileReadManyResult,
    FileReadRequest,
    FileReadResult,
    FileRootListRequest,
    FileRootListResult,
    FileSearchBody,
    FileSearchRequest,
    FileSearchResult,
    FileSearchSessionListRequest,
    FileSearchSessionListResult,
    FileSearchSessionMoreBody,
    FileSearchSessionMoreRequest,
    FileSearchSessionPage,
    FileSearchSessionStartBody,
    FileSearchSessionStartRequest,
    FileSearchSessionStopRequest,
    FileSearchSessionStopResult,
    FileTailBody,
    FileTailRequest,
    FileTailResult,
    FileWriteBody,
    FileWriteRequest,
    FileWriteResult,
    GitStatusBody,
    GitStatusRequest,
    GitStatusResult,
    Heartbeat,
    ImagePreviewBody,
    ImagePreviewRequest,
    ImagePreviewResult,
    LaunchdConfigBody,
    LaunchdConfigRequest,
    LaunchdConfigResult,
    LaunchdControlBody,
    LaunchdControlRequest,
    LaunchdControlResult,
    LaunchdListBody,
    LaunchdListRequest,
    LaunchdListResult,
    LaunchdStatusBody,
    LaunchdStatusRequest,
    LaunchdStatusResult,
    OperatorConfigSetBody,
    OperatorConfigSnapshot,
    OperatorConfigUpdateResult,
    PathMutationBody,
    PathMutationRequest,
    PathMutationResult,
    PdfComposeBody,
    PdfComposeRequest,
    PdfComposeResult,
    PdfRenderBody,
    PdfRenderRequest,
    PdfRenderResult,
    PdfRewriteBody,
    PdfRewriteRequest,
    PdfRewriteResult,
    PingRequest,
    PingResponse,
    PingResult,
    PortLookupBody,
    PortLookupRequest,
    PortLookupResult,
    ProcessInfoBody,
    ProcessInfoRequest,
    ProcessInfoResult,
    ProcessListBody,
    ProcessListRequest,
    ProcessListResult,
    ProcessSignalBody,
    ProcessSignalRequest,
    ProcessSignalResult,
    ProcessTerminateBody,
    ProcessTerminateRequest,
    ProcessTerminateResult,
    ProfileReadinessBody,
    ProfileReadinessRequest,
    ProfileReadinessResult,
    PtySessionCancelRequest,
    PtySessionDiscardRequest,
    PtySessionDiscardResult,
    PtySessionInputBody,
    PtySessionInputRequest,
    PtySessionInputResult,
    PtySessionLineOutput,
    PtySessionLineOutputBody,
    PtySessionLineOutputRequest,
    PtySessionOutput,
    PtySessionOutputBody,
    PtySessionOutputRequest,
    PtySessionResizeBody,
    PtySessionResizeRequest,
    PtySessionResizeResult,
    PtySessionSnapshot,
    PtySessionStartBody,
    PtySessionStartRequest,
    PtySessionStatusRequest,
    RegisteredDevice,
    RegisteredDeviceList,
    ReplacementCommitIntentBody,
    ReplacementCommitIntentRequest,
    ReplacementCommitIntentResult,
    ReplacementPrepareBody,
    ReplacementPrepareRequest,
    ReplacementPrepareResult,
    ReplacementStatusRequest,
    ReplacementStatusResult,
    RevokeResult,
    ServiceActionBody,
    ServiceActionRequest,
    ServiceActionResult,
    ServiceLogsBody,
    ServiceLogsRequest,
    ServiceLogsResult,
    ServiceStatusBody,
    ServiceStatusRequest,
    ServiceStatusResult,
    SessionListBody,
    SessionListRequest,
    SessionListResult,
    SessionSignalBody,
    SessionSignalRequest,
    SessionSignalResult,
    SystemHealthRequest,
    SystemHealthResult,
    TransferCloseRequest,
    TransferCloseResult,
    TransferStatusRequest,
    TransferStatusResult,
    TreeInspectBody,
    TreeInspectRequest,
    TreeInspectResult,
    TreeMutationBody,
    TreeMutationRequest,
    TreeMutationResult,
    UploadChunkBody,
    UploadChunkRequest,
    UploadChunkResult,
    UploadFinishRequest,
    UploadFinishResult,
    UploadStartBody,
    UploadStartRequest,
    UploadStartResult,
    UsageStatsResult,
    WindowsDirectoryIntentBody,
    WindowsDirectoryIntentRequest,
    WindowsDirectoryIntentResult,
    WindowsDirectoryPlanBody,
    WindowsDirectoryPlanRequest,
    WindowsDirectoryPlanResult,
    WindowsFileMovePlanBody,
    WindowsFileMovePlanRequest,
    WindowsFileMovePlanResult,
    WindowsServiceConfigBody,
    WindowsServiceConfigRequest,
    WindowsServiceConfigResult,
    WindowsServiceControlBody,
    WindowsServiceControlRequest,
    WindowsServiceControlResult,
    WindowsServiceListBody,
    WindowsServiceListRequest,
    WindowsServiceListResult,
    XlsxRangeEditBody,
    XlsxRangeEditRequest,
)

AgentReply = (
    CommandResult
    | ArchiveInspectResult
    | ArchiveExtractResult
    | ArchiveCreateResult
    | CommandDiscoveryResult
    | PingResult
    | FileReadResult
    | BinaryReadResult
    | BinaryWriteResult
    | UploadStartResult
    | ReplacementPrepareResult
    | ReplacementCommitIntentResult
    | ReplacementStatusResult
    | WindowsDirectoryPlanResult
    | WindowsFileMovePlanResult
    | WindowsDirectoryIntentResult
    | UploadChunkResult
    | UploadFinishResult
    | DownloadStartResult
    | DownloadChunkResult
    | TransferStatusResult
    | TransferCloseResult
    | DocumentPreviewResult
    | DocumentEditResult
    | PdfComposeResult
    | PdfRenderResult
    | PdfRewriteResult
    | ImagePreviewResult
    | FileLineReadResult
    | FileTailResult
    | FileReadManyResult
    | FileRootListResult
    | DirectoryListResult
    | DirectoryTreeResult
    | FileInfoResult
    | FileWriteResult
    | FileAppendResult
    | FileEditResult
    | FileSearchResult
    | FileSearchSessionPage
    | FileSearchSessionListResult
    | FileSearchSessionStopResult
    | PathMutationResult
    | ProcessListResult
    | ProcessInfoResult
    | ServiceStatusResult
    | WindowsServiceListResult
    | WindowsServiceConfigResult
    | LaunchdConfigResult
    | LaunchdControlResult
    | LaunchdListResult
    | LaunchdStatusResult
    | WindowsServiceControlResult
    | ProcessTerminateResult
    | ProcessSignalResult
    | ServiceActionResult
    | CommandSessionSnapshot
    | CommandSessionOutput
    | CommandSessionLineOutput
    | CommandSessionInputResult
    | CommandSessionStdinCloseResult
    | CommandSessionDiscardResult
    | SessionListResult
    | SessionSignalResult
    | PtySessionSnapshot
    | PtySessionOutput
    | PtySessionLineOutput
    | PtySessionInputResult
    | PtySessionResizeResult
    | PtySessionDiscardResult
    | SystemHealthResult
    | AcceleratorStatusResult
    | ProfileReadinessResult
    | TreeInspectResult
    | TreeMutationResult
    | PortLookupResult
    | ServiceLogsResult
    | GitStatusResult
)


@dataclass
class AgentConnection:
    websocket: WebSocket
    connected_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = field(default_factory=lambda: datetime.now(UTC))
    hostname: str | None = None
    platform: str | None = None
    version: str | None = None
    protocol_version: int | None = None
    capabilities: list[str] = field(default_factory=list)
    pending: dict[str, asyncio.Future[AgentReply]] = field(default_factory=dict)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    configure_audit_for(settings)
    yield


def configure_audit_for(settings: Settings):
    journal = current_journal()
    if journal is not None and journal.path == settings.audit_file:
        return journal
    return configure_audit(
        settings.audit_file,
        fsync=settings.audit_fsync,
        recover_truncated_tail=settings.audit_recover_truncated_tail,
        max_bytes=settings.audit_max_bytes,
        retention_files=settings.audit_retention_files,
        remote_url=settings.audit_remote_url,
        remote_token=settings.audit_remote_token,
        remote_required=settings.audit_remote_required,
        remote_timeout_s=settings.audit_remote_timeout_s,
    )


app = FastAPI(
    title="Remote MCP Commander Gateway",
    version=__version__,
    lifespan=lifespan,
)
connections: dict[str, AgentConnection] = {}
SettingsDep = Annotated[Settings, Depends(get_settings)]
AuthorizationHeader = Annotated[str | None, Header()]


@lru_cache
def registry_for(path: str) -> DeviceRegistry:
    return DeviceRegistry(Path(path).expanduser())


@lru_cache
def approval_store() -> ApprovalStore:
    return ApprovalStore()


def require_control_token(
    settings: SettingsDep,
    authorization: AuthorizationHeader = None,
) -> None:
    expected = f"Bearer {settings.control_token}"
    if authorization is None or not secrets.compare_digest(authorization, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid control token",
        )


def require_approval_admin_token(
    settings: SettingsDep,
    authorization: AuthorizationHeader = None,
) -> None:
    if not settings.approval_admin_token:
        raise HTTPException(status_code=503, detail="mutation approvals are not configured")
    expected = f"Bearer {settings.approval_admin_token}"
    if authorization is None or not secrets.compare_digest(authorization, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid approval token"
        )


def process_approval_target(pid: int, create_time_ms: int) -> str:
    return f"pid:{pid}@{create_time_ms}"


def service_approval_operation(action: str) -> str:
    return f"service.{action}"


def process_signal_approval_operation(requested_signal: str) -> str:
    return f"process.signal.{requested_signal}"


PROCESS_APPROVAL_TARGET_RE = re.compile(r"^pid:(?:[2-9]|[1-9][0-9]+)@[1-9][0-9]*$")
SERVICE_APPROVAL_TARGET_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,256}$")
PTY_APPROVAL_TARGET_RE = re.compile(r"^argv-sha256:[a-f0-9]{64}$")
COMMAND_SESSION_ID_RE = re.compile(SESSION_ID_PATTERN)


def validate_command_session_id(session_id: str) -> None:
    if COMMAND_SESSION_ID_RE.fullmatch(session_id) is None:
        raise HTTPException(status_code=422, detail="invalid command session id")


def validate_approval_target(operation: str, target: str) -> None:
    if operation == "process.terminate" or operation.startswith("process.signal."):
        valid = PROCESS_APPROVAL_TARGET_RE.fullmatch(target) is not None
    elif operation == "filesystem.windows_directory.intent":
        valid = re.fullmatch(r"directory-intent-sha256:[a-f0-9]{64}", target) is not None
    elif operation == "file.replacement.commit":
        valid = re.fullmatch(r"replacement-commit-sha256:[a-f0-9]{64}", target) is not None
    elif operation == "file.replacement.prepare":
        valid = re.fullmatch(r"replacement-prepare-sha256:[a-f0-9]{64}", target) is not None
    elif operation == "file.upload.create":
        valid = re.fullmatch(r"upload-sha256:[a-f0-9]{64}", target) is not None
    elif operation.startswith("service.macos_launchd."):
        valid = re.fullmatch(r"launchd-sha256:[a-f0-9]{64}", target) is not None
    elif operation.startswith("service.windows_scm."):
        valid = re.fullmatch(r"windows-scm-sha256:[a-f0-9]{64}", target) is not None
    elif operation == "pty.start":
        valid = PTY_APPROVAL_TARGET_RE.fullmatch(target) is not None
    else:
        valid = SERVICE_APPROVAL_TARGET_RE.fullmatch(target) is not None
    if not valid:
        raise HTTPException(status_code=422, detail="invalid approval target for operation")


def enforce_agent_policy(agent_id: str, argv: list[str], settings: Settings) -> None:
    generic_error = validate_generic_argv(
        argv,
        mode=settings.operation_mode,
        personal_allowlist=settings.executable_allowlist,
    )
    if generic_error is not None:
        audit("command_denied", agent_id=agent_id, executable=Path(argv[0]).name)
        raise HTTPException(status_code=403, detail=generic_error)
    policy = settings.agent_policies.get(agent_id)
    if policy is None:
        return
    executable = Path(argv[0]).name
    if executable not in policy:
        audit("command_denied", agent_id=agent_id, executable=executable)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"gateway policy denied executable: {executable}",
        )


def enforce_pty_policy(agent_id: str, argv: list[str], settings: Settings) -> None:
    policy_error = validate_pty_argv(argv)
    executable = Path(argv[0]).name if argv else ""
    if policy_error is not None:
        audit("pty_session_denied", agent_id=agent_id, executable=executable)
        raise HTTPException(status_code=403, detail=policy_error)
    policy = settings.pty_agent_policies.get(agent_id)
    if policy is None and settings.personal_mode:
        policy = settings.pty_executable_allowlist
    if policy is None or executable not in policy:
        audit("pty_session_denied", agent_id=agent_id, executable=executable)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"gateway PTY policy denied executable: {executable}",
        )


def require_agent_capability(connection: AgentConnection, capability: str) -> None:
    if capability not in connection.capabilities:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"agent does not advertise capability: {capability}",
        )


def agent_info(agent_id: str, connection: AgentConnection) -> AgentInfo:
    return AgentInfo(
        agent_id=agent_id,
        hostname=connection.hostname,
        platform=connection.platform,
        version=connection.version,
        protocol_version=connection.protocol_version,
        capabilities=connection.capabilities,
        connected_at=connection.connected_at,
        last_seen=connection.last_seen,
    )


def negotiate_protocol(protocol_min: int, protocol_max: int) -> int | None:
    lower = max(PROTOCOL_MIN_SUPPORTED, protocol_min)
    upper = min(PROTOCOL_MAX_SUPPORTED, protocol_max)
    return upper if lower <= upper else None


def pending_request(connection: AgentConnection, request_id: str) -> asyncio.Future[AgentReply]:
    future: asyncio.Future[AgentReply] = asyncio.get_running_loop().create_future()
    connection.pending[request_id] = future
    return future


def bearer_value(authorization: str | None) -> str | None:
    prefix = "Bearer "
    if authorization is None or not authorization.startswith(prefix):
        return None
    value = authorization[len(prefix) :]
    return value or None


async def agent_auth_source(
    agent_id: str,
    authorization: str | None,
    settings: Settings,
) -> str | None:
    token = bearer_value(authorization)
    if token is None:
        return None

    registry = registry_for(str(settings.registry_file))
    registered = await registry.get(agent_id)
    if registered is not None:
        if await registry.verify(agent_id, token):
            return "registry"
        return None

    static_token = settings.token_for_agent(agent_id)
    if static_token is not None and secrets.compare_digest(token, static_token):
        return "static"
    return None


@app.post(
    "/api/v1/approvals",
    dependencies=[Depends(require_approval_admin_token)],
    status_code=status.HTTP_201_CREATED,
)
async def create_approval(body: ApprovalCreateBody, settings: SettingsDep) -> ApprovalTicket:
    validate_approval_target(body.operation, body.target)
    grant, approval_secret = await approval_store().issue(
        agent_id=body.agent_id,
        operation=body.operation,
        target=body.target,
        ttl_s=settings.approval_ttl_s,
    )
    audit_required(
        "approval_issued",
        approval_id=grant.approval_id,
        agent_id=grant.agent_id,
        operation=grant.operation,
        target=grant.target,
        expires_at=grant.expires_at.isoformat(),
    )
    return ApprovalTicket(
        approval_id=grant.approval_id,
        approval_secret=approval_secret,
        agent_id=grant.agent_id,
        operation=body.operation,
        target=grant.target,
        expires_at=grant.expires_at,
    )


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get(
    "/api/v1/audit",
    dependencies=[Depends(require_control_token)],
)
async def list_audit_records(
    settings: SettingsDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    event: Annotated[str | None, Query(max_length=128)] = None,
    agent_id: Annotated[str | None, Query(max_length=128)] = None,
) -> AuditQueryResult:
    journal = configure_audit_for(settings)
    records, truncated = await asyncio.to_thread(
        journal.read_recent,
        limit=limit,
        event=event,
        agent_id=agent_id,
        max_scan_bytes=settings.audit_query_max_scan_bytes,
    )
    return AuditQueryResult(records=records, scan_truncated=truncated)


@app.get(
    "/api/v1/audit/usage",
    dependencies=[Depends(require_control_token)],
)
async def get_audit_usage_stats(
    settings: SettingsDep,
    agent_id: Annotated[str | None, Query(max_length=128)] = None,
) -> UsageStatsResult:
    journal = configure_audit_for(settings)
    return await asyncio.to_thread(
        journal.usage_stats,
        agent_id=agent_id,
        max_scan_bytes=settings.audit_query_max_scan_bytes,
    )


@app.get(
    "/api/v1/audit/verify",
    dependencies=[Depends(require_control_token)],
)
async def verify_audit_records(settings: SettingsDep) -> AuditVerificationResult:
    journal = configure_audit_for(settings)
    return await asyncio.to_thread(journal.verify)


def _operator_config_values(settings: Settings) -> dict[str, int | float]:
    return {key: getattr(settings, key) for key in sorted(OPERATOR_MUTABLE_FIELDS)}


def operator_config_snapshot(settings: Settings) -> OperatorConfigSnapshot:
    base = Settings(operator_config_path=settings.operator_config_path)
    overrides = read_operator_overrides(base.operator_config_file)
    desired = apply_operator_overrides(base, overrides)
    effective_values = _operator_config_values(settings)
    desired_values = _operator_config_values(desired)
    return OperatorConfigSnapshot(
        operation_mode=settings.operation_mode,
        config_path=str(base.operator_config_file),
        mutable_keys=sorted(OPERATOR_MUTABLE_FIELDS),
        effective=effective_values,
        overrides=overrides,
        desired=desired_values,
        restart_required=effective_values != desired_values,
    )


@app.get(
    "/api/v1/operator-config",
    dependencies=[Depends(require_control_token)],
)
async def get_operator_config(settings: SettingsDep) -> OperatorConfigSnapshot:
    try:
        return await asyncio.to_thread(operator_config_snapshot, settings)
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post(
    "/api/v1/operator-config",
    dependencies=[Depends(require_control_token)],
)
async def set_operator_config(
    body: OperatorConfigSetBody, settings: SettingsDep
) -> OperatorConfigUpdateResult:
    if settings.operation_mode != "personal":
        raise HTTPException(status_code=403, detail="operator config changes require Personal mode")

    base = Settings(operator_config_path=settings.operator_config_path)
    try:
        overrides = await asyncio.to_thread(read_operator_overrides, base.operator_config_file)
        candidate = dict(overrides)
        if body.value is None:
            candidate.pop(body.key, None)
        else:
            candidate[body.key] = body.value
        candidate = normalize_operator_overrides(candidate)
        apply_operator_overrides(base, candidate)
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    audit_required(
        "operator_config_update_requested",
        key=body.key,
        reset=body.value is None,
    )
    try:
        await asyncio.to_thread(write_operator_overrides, base.operator_config_file, candidate)
        snapshot = await asyncio.to_thread(operator_config_snapshot, settings)
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    audit(
        "operator_config_updated",
        key=body.key,
        reset=body.value is None,
        restart_required=snapshot.restart_required,
    )
    return OperatorConfigUpdateResult(
        key=body.key,
        value=body.value,
        removed=body.value is None,
        snapshot=snapshot,
    )


@app.post(
    "/api/v1/enrollments",
    dependencies=[Depends(require_control_token)],
    status_code=status.HTTP_201_CREATED,
)
async def create_enrollment(body: EnrollmentCreateBody, settings: SettingsDep) -> EnrollmentTicket:
    audit_required("enrollment_create_requested", agent_id=body.agent_id)
    registry = registry_for(str(settings.registry_file))
    code, expires_at = await registry.create_enrollment(body.agent_id, settings.enrollment_ttl_s)
    audit("enrollment_created", agent_id=body.agent_id, expires_at=expires_at.isoformat())
    return EnrollmentTicket(agent_id=body.agent_id, code=code, expires_at=expires_at)


@app.post("/api/v1/enrollments/claim")
async def claim_enrollment(
    body: EnrollmentClaimBody,
    settings: SettingsDep,
) -> EnrollmentClaimResult:
    audit_required("enrollment_claim_requested", agent_id=body.agent_id)
    registry = registry_for(str(settings.registry_file))
    try:
        token = await registry.claim_enrollment(body.agent_id, body.code)
    except ValueError as exc:
        audit("enrollment_claim_failed", agent_id=body.agent_id)
        raise HTTPException(status_code=401, detail="invalid or expired enrollment code") from exc

    old = connections.get(body.agent_id)
    if old is not None:
        await old.websocket.close(code=4002, reason="device credential rotated")
    audit("enrollment_claimed", agent_id=body.agent_id)
    return EnrollmentClaimResult(agent_id=body.agent_id, agent_token=token)


@app.get(
    "/api/v1/registrations",
    dependencies=[Depends(require_control_token)],
)
async def list_registrations(settings: SettingsDep) -> RegisteredDeviceList:
    registry = registry_for(str(settings.registry_file))
    records = await registry.list_devices()
    devices = [
        RegisteredDevice(
            agent_id=record.agent_id,
            created_at=record.created_at,
            revoked_at=record.revoked_at,
        )
        for record in records
    ]
    return RegisteredDeviceList(devices=devices)


@app.post(
    "/api/v1/agents/{agent_id}/revoke",
    dependencies=[Depends(require_control_token)],
)
async def revoke_agent(agent_id: str, settings: SettingsDep) -> RevokeResult:
    audit_required("agent_revoke_requested", agent_id=agent_id)
    registry = registry_for(str(settings.registry_file))
    if not await registry.revoke(agent_id):
        raise HTTPException(status_code=404, detail="registered device not found")
    connection = connections.get(agent_id)
    if connection is not None:
        await connection.websocket.close(code=4001, reason="device revoked")
    audit("agent_revoked", agent_id=agent_id)
    return RevokeResult(agent_id=agent_id, revoked=True)


@app.get("/api/v1/agents", dependencies=[Depends(require_control_token)])
async def list_agents() -> AgentList:
    agents = [
        agent_info(agent_id, connection) for agent_id, connection in sorted(connections.items())
    ]
    return AgentList(agents=agents)


@app.get(
    "/api/v1/agents/{agent_id}",
    dependencies=[Depends(require_control_token)],
)
async def get_agent(agent_id: str) -> AgentInfo:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    return agent_info(agent_id, connection)


@app.get(
    "/api/v1/agents/{agent_id}/commands/discovery",
    dependencies=[Depends(require_control_token)],
)
async def discover_agent_commands(
    agent_id: str, settings: SettingsDep
) -> CommandDiscoveryResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.discovery")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = CommandDiscoveryRequest(request_id=request_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, CommandDiscoveryResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent command discovery timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/execute",
    dependencies=[Depends(require_control_token)],
)
async def execute(agent_id: str, body: ExecuteBody, settings: SettingsDep) -> CommandResult:
    request_id = uuid.uuid4().hex
    stage = "agent_connection"
    try:
        connection = connections.get(agent_id)
        if connection is None:
            raise HTTPException(status_code=404, detail="agent not connected")

        stage = "command_policy"
        enforce_agent_policy(agent_id, body.argv, settings)
        stage = "agent_capability"
        if body.cwd is not None:
            require_agent_capability(connection, "command.cwd")
        if body.env:
            require_agent_capability(connection, "command.env")
        if body.timeout_s is not None:
            require_agent_capability(connection, "command.timeout")
    except HTTPException as exc:
        audit(
            "command_preflight_failed",
            agent_id=agent_id,
            request_id=request_id,
            stage=stage,
            status_code=exc.status_code,
        )
        exc.headers = {**(exc.headers or {}), "X-Commander-Request-ID": request_id}
        raise
    future = pending_request(connection, request_id)
    audit(
        "command_requested",
        agent_id=agent_id,
        request_id=request_id,
        executable=Path(body.argv[0]).name,
        argc=len(body.argv),
        cwd=body.cwd,
        env_keys=sorted(body.env),
        timeout_s=body.timeout_s,
    )

    try:
        request = CommandRequest(
            request_id=request_id, argv=body.argv, cwd=body.cwd, env=body.env,
            timeout_s=body.timeout_s,
        )
        await connection.websocket.send_text(request.model_dump_json())
        effective_timeout = body.timeout_s or settings.exec_timeout_s
        reply = await asyncio.wait_for(
            future, timeout=max(settings.request_timeout_s, effective_timeout + 5.0)
        )
        if not isinstance(reply, CommandResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "command_completed",
            agent_id=agent_id,
            request_id=request_id,
            returncode=reply.returncode,
            rejected=reply.rejected,
            timed_out=reply.timed_out,
        )
        return reply
    except TimeoutError as exc:
        audit("command_timeout", agent_id=agent_id, request_id=request_id)
        raise HTTPException(status_code=504, detail="agent request timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/sessions",
    dependencies=[Depends(require_control_token)],
)
async def list_runtime_sessions(
    agent_id: str, body: SessionListBody, settings: SettingsDep
) -> SessionListResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.session_list")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = SessionListRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, SessionListResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "runtime_sessions_listed",
            agent_id=agent_id,
            kind=body.kind,
            include_completed=body.include_completed,
            count=len(reply.sessions),
            total_count=reply.total_count,
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session list timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/sessions/{session_id}/signal",
    dependencies=[Depends(require_control_token)],
)
async def signal_runtime_session(
    agent_id: str,
    session_id: str,
    body: SessionSignalBody,
    settings: SettingsDep,
) -> SessionSignalResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.session_signal")
    if not settings.personal_mode or settings.personal_process_approval_required:
        raise HTTPException(
            status_code=403,
            detail="session signal is available only in personal mode without process approval",
        )
    request_id = uuid.uuid4().hex
    audit_required(
        "session_signal_requested",
        agent_id=agent_id,
        session_id=session_id,
        kind=body.kind,
        signal=body.signal,
    )
    future = pending_request(connection, request_id)
    try:
        request = SessionSignalRequest(
            request_id=request_id,
            session_id=session_id,
            kind=body.kind,
            signal=body.signal,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, SessionSignalResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "session_signal_result",
            agent_id=agent_id,
            session_id=session_id,
            kind=body.kind,
            signal=body.signal,
            signal_sent=reply.signal_sent,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session signal timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/commands/sessions",
    dependencies=[Depends(require_control_token)],
)
async def start_command_session(
    agent_id: str, body: CommandSessionStartBody, settings: SettingsDep
) -> CommandSessionSnapshot:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    enforce_agent_policy(agent_id, body.argv, settings)
    if body.cwd is not None:
        require_agent_capability(connection, "command.cwd")
    if body.env:
        require_agent_capability(connection, "command.env")
    if body.timeout_s is not None:
        require_agent_capability(connection, "command.timeout")
    request_id = uuid.uuid4().hex
    session_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    audit(
        "command_session_start_requested",
        agent_id=agent_id,
        session_id=session_id,
        executable=Path(body.argv[0]).name,
        argc=len(body.argv),
        cwd=body.cwd,
        env_keys=sorted(body.env),
        timeout_s=body.timeout_s,
    )
    try:
        request = CommandSessionStartRequest(
            request_id=request_id,
            session_id=session_id,
            argv=body.argv,
            cwd=body.cwd,
            env=body.env,
            timeout_s=body.timeout_s,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, CommandSessionSnapshot):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "command_session_started",
            agent_id=agent_id,
            session_id=session_id,
            state=reply.state,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session start timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.get(
    "/api/v1/agents/{agent_id}/commands/sessions/{session_id}",
    dependencies=[Depends(require_control_token)],
)
async def get_command_session(
    agent_id: str, session_id: str, settings: SettingsDep
) -> CommandSessionSnapshot:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = CommandSessionStatusRequest(request_id=request_id, session_id=session_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, CommandSessionSnapshot):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session status timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/commands/sessions/{session_id}/cancel",
    dependencies=[Depends(require_control_token)],
)
async def cancel_command_session(
    agent_id: str, session_id: str, settings: SettingsDep
) -> CommandSessionSnapshot:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    audit("command_session_cancel_requested", agent_id=agent_id, session_id=session_id)
    try:
        request = CommandSessionCancelRequest(request_id=request_id, session_id=session_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, CommandSessionSnapshot):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "command_session_cancelled",
            agent_id=agent_id,
            session_id=session_id,
            state=reply.state,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session cancel timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/commands/sessions/{session_id}/input",
    dependencies=[Depends(require_control_token)],
)
async def write_command_session_input(
    agent_id: str, session_id: str, body: CommandSessionInputBody, settings: SettingsDep
) -> CommandSessionInputResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.stdin")
    input_bytes = len(body.data.encode())
    if input_bytes > settings.session_input_max_bytes:
        raise HTTPException(status_code=413, detail="command input exceeds byte limit")
    request_id = uuid.uuid4().hex
    audit_required(
        "command_session_input_requested", agent_id=agent_id,
        session_id=session_id, input_bytes=input_bytes,
    )
    future = pending_request(connection, request_id)
    try:
        request = CommandSessionInputRequest(
            request_id=request_id, session_id=session_id, data=body.data
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, CommandSessionInputResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent command input timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/commands/sessions/{session_id}/stdin/close",
    dependencies=[Depends(require_control_token)],
)
async def close_command_session_stdin(
    agent_id: str, session_id: str, settings: SettingsDep
) -> CommandSessionStdinCloseResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.stdin")
    request_id = uuid.uuid4().hex
    audit_required(
        "command_session_stdin_close_requested", agent_id=agent_id, session_id=session_id
    )
    future = pending_request(connection, request_id)
    try:
        request = CommandSessionStdinCloseRequest(
            request_id=request_id, session_id=session_id
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, CommandSessionStdinCloseResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent stdin close timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/commands/sessions/{session_id}/output",
    dependencies=[Depends(require_control_token)],
)
async def get_command_session_output(
    agent_id: str,
    session_id: str,
    body: CommandSessionOutputBody,
    settings: SettingsDep,
) -> CommandSessionOutput:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if body.wait_ms:
        require_agent_capability(connection, "command.output_char_wait")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = CommandSessionOutputRequest(
            request_id=request_id,
            session_id=session_id,
            **body.model_dump(),
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=max(settings.request_timeout_s, body.wait_ms / 1000 + 2),
        )
        if not isinstance(reply, CommandSessionOutput):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session output timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/commands/sessions/{session_id}/output/lines",
    dependencies=[Depends(require_control_token)],
)
async def get_command_session_output_lines(
    agent_id: str,
    session_id: str,
    body: CommandSessionLineOutputBody,
    settings: SettingsDep,
) -> CommandSessionLineOutput:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.output_lines")
    if body.wait_ms > 0:
        require_agent_capability(connection, "command.output_wait")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = CommandSessionLineOutputRequest(
            request_id=request_id, session_id=session_id, **body.model_dump()
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply_timeout = max(
            settings.request_timeout_s, body.wait_ms / 1000.0 + 2.0
        )
        reply = await asyncio.wait_for(future, timeout=reply_timeout)
        if not isinstance(reply, CommandSessionLineOutput):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session line output timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/commands/sessions/{session_id}/discard",
    dependencies=[Depends(require_control_token)],
)
async def discard_command_session(
    agent_id: str,
    session_id: str,
    settings: SettingsDep,
) -> CommandSessionDiscardResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = CommandSessionDiscardRequest(request_id=request_id, session_id=session_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, CommandSessionDiscardResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "command_session_discarded",
            agent_id=agent_id,
            session_id=session_id,
            discarded=reply.discarded,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent session discard timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pty/sessions",
    dependencies=[Depends(require_control_token)],
)
async def start_pty_session(
    agent_id: str, body: PtySessionStartBody, settings: SettingsDep
) -> PtySessionSnapshot:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty")
    windows_terminal = (
        "command.pty_windows_fixed" in connection.capabilities
        or (connection.platform or "").lower().startswith("windows")
    )
    if windows_terminal:
        require_agent_capability(connection, "command.pty_windows_fixed")
        if not settings.personal_mode or not settings.windows_conpty_enabled:
            raise HTTPException(status_code=403, detail="Windows terminal is disabled by Gateway")
        error = validate_windows_conpty_profile(body.argv, cwd=body.cwd, env=body.env)
        if error is not None:
            raise HTTPException(status_code=403, detail=error)
        policy = settings.pty_agent_policies.get(agent_id)
        if policy is None or body.argv[0] not in policy:
            raise HTTPException(
                status_code=403, detail="explicit Windows PTY Agent policy required",
            )
    if body.cwd is not None:
        require_agent_capability(connection, "command.cwd")
    if body.env:
        require_agent_capability(connection, "command.env")
    enforce_pty_policy(agent_id, body.argv, settings)
    target = pty_approval_target(body.argv, body.cwd, body.env)
    has_approval_id = body.approval_id is not None
    has_approval_secret = body.approval_secret is not None
    if has_approval_id != has_approval_secret:
        raise HTTPException(
            status_code=422, detail="both PTY approval fields are required together"
        )

    approval_required = (
        windows_terminal or not settings.personal_mode or settings.personal_pty_approval_required
    )
    grant = None
    if approval_required or has_approval_id:
        if body.approval_id is None or body.approval_secret is None:
            raise HTTPException(status_code=403, detail="PTY approval is required")
        try:
            grant = await approval_store().consume(
                approval_id=body.approval_id,
                secret=body.approval_secret,
                agent_id=agent_id,
                operation="pty.start",
                target=target,
            )
        except ApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    request_id = uuid.uuid4().hex
    session_id = uuid.uuid4().hex
    if grant is not None:
        audit_required(
            "approval_consumed",
            approval_id=grant.approval_id,
            agent_id=agent_id,
            operation=grant.operation,
            target=grant.target,
        )
    else:
        audit_required(
            "pty_personal_approval_bypassed",
            agent_id=agent_id,
            target=target,
        )
    audit_required(
        "pty_session_start_requested",
        agent_id=agent_id,
        session_id=session_id,
        executable=Path(body.argv[0]).name,
        argc=len(body.argv),
        columns=body.columns,
        rows=body.rows,
        cwd=body.cwd,
        env_keys=sorted(body.env),
    )
    future = pending_request(connection, request_id)
    try:
        request = PtySessionStartRequest(
            request_id=request_id,
            session_id=session_id,
            argv=body.argv,
            cwd=body.cwd,
            env=body.env,
            columns=body.columns,
            rows=body.rows,
            approved_start=windows_terminal and grant is not None,
        )
        wire = request.model_dump_json(exclude=None if windows_terminal else {"approved_start"})
        await connection.websocket.send_text(wire)
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PtySessionSnapshot) or (
            windows_terminal and (reply.request_id != request_id or reply.session_id != session_id)
        ):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "pty_session_started",
            agent_id=agent_id,
            session_id=session_id,
            state=reply.state,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY start timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.get(
    "/api/v1/agents/{agent_id}/pty/sessions/{session_id}",
    dependencies=[Depends(require_control_token)],
)
async def get_pty_session(
    agent_id: str, session_id: str, settings: SettingsDep
) -> PtySessionSnapshot:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        await connection.websocket.send_text(
            PtySessionStatusRequest(request_id=request_id, session_id=session_id).model_dump_json()
        )
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PtySessionSnapshot):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY status timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pty/sessions/{session_id}/input",
    dependencies=[Depends(require_control_token)],
)
async def write_pty_input(
    agent_id: str,
    session_id: str,
    body: PtySessionInputBody,
    settings: SettingsDep,
) -> PtySessionInputResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty")
    input_bytes = len(body.data.encode())
    if input_bytes > settings.pty_input_max_bytes:
        raise HTTPException(status_code=413, detail="PTY input exceeds byte limit")
    request_id = uuid.uuid4().hex
    audit_required(
        "pty_session_input_requested",
        agent_id=agent_id,
        session_id=session_id,
        input_bytes=input_bytes,
    )
    future = pending_request(connection, request_id)
    try:
        await connection.websocket.send_text(
            PtySessionInputRequest(
                request_id=request_id, session_id=session_id, data=body.data
            ).model_dump_json()
        )
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PtySessionInputResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY input timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pty/sessions/{session_id}/resize",
    dependencies=[Depends(require_control_token)],
)
async def resize_pty_session(
    agent_id: str,
    session_id: str,
    body: PtySessionResizeBody,
    settings: SettingsDep,
) -> PtySessionResizeResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty")
    request_id = uuid.uuid4().hex
    audit_required(
        "pty_session_resize_requested",
        agent_id=agent_id,
        session_id=session_id,
        columns=body.columns,
        rows=body.rows,
    )
    future = pending_request(connection, request_id)
    try:
        await connection.websocket.send_text(
            PtySessionResizeRequest(
                request_id=request_id,
                session_id=session_id,
                columns=body.columns,
                rows=body.rows,
            ).model_dump_json()
        )
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PtySessionResizeResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY resize timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pty/sessions/{session_id}/output",
    dependencies=[Depends(require_control_token)],
)
async def get_pty_output(
    agent_id: str,
    session_id: str,
    body: PtySessionOutputBody,
    settings: SettingsDep,
) -> PtySessionOutput:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty")
    if body.wait_ms:
        require_agent_capability(connection, "command.output_char_wait")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        await connection.websocket.send_text(
            PtySessionOutputRequest(
                request_id=request_id,
                session_id=session_id,
                offset=body.offset,
                max_chars=body.max_chars, wait_ms=body.wait_ms,
            ).model_dump_json()
        )
        reply = await asyncio.wait_for(
            future, timeout=max(settings.request_timeout_s, body.wait_ms / 1000 + 2),
        )
        if not isinstance(reply, PtySessionOutput):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY output timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pty/sessions/{session_id}/output/lines",
    dependencies=[Depends(require_control_token)],
)
async def get_pty_output_lines(
    agent_id: str,
    session_id: str,
    body: PtySessionLineOutputBody,
    settings: SettingsDep,
) -> PtySessionLineOutput:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty_output_lines")
    if body.wait_ms > 0:
        require_agent_capability(connection, "command.output_wait")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = PtySessionLineOutputRequest(
            request_id=request_id, session_id=session_id, **body.model_dump()
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply_timeout = max(
            settings.request_timeout_s, body.wait_ms / 1000.0 + 2.0
        )
        reply = await asyncio.wait_for(future, timeout=reply_timeout)
        if not isinstance(reply, PtySessionLineOutput):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY line output timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pty/sessions/{session_id}/cancel",
    dependencies=[Depends(require_control_token)],
)
async def cancel_pty_session(
    agent_id: str, session_id: str, settings: SettingsDep
) -> PtySessionSnapshot:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty")
    request_id = uuid.uuid4().hex
    audit_required("pty_session_cancel_requested", agent_id=agent_id, session_id=session_id)
    future = pending_request(connection, request_id)
    try:
        await connection.websocket.send_text(
            PtySessionCancelRequest(request_id=request_id, session_id=session_id).model_dump_json()
        )
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PtySessionSnapshot):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY cancel timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pty/sessions/{session_id}/discard",
    dependencies=[Depends(require_control_token)],
)
async def discard_pty_session(
    agent_id: str, session_id: str, settings: SettingsDep
) -> PtySessionDiscardResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "command.pty")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        await connection.websocket.send_text(
            PtySessionDiscardRequest(request_id=request_id, session_id=session_id).model_dump_json()
        )
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PtySessionDiscardResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "pty_session_discarded",
            agent_id=agent_id,
            session_id=session_id,
            discarded=reply.discarded,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PTY discard timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/ping",
    dependencies=[Depends(require_control_token)],
)
async def ping_agent(agent_id: str, settings: SettingsDep) -> PingResponse:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")

    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    started = perf_counter()
    try:
        request = PingRequest(request_id=request_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PingResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        round_trip_ms = round((perf_counter() - started) * 1000, 3)
        audit("agent_ping", agent_id=agent_id, round_trip_ms=round_trip_ms)
        return PingResponse(
            agent_id=agent_id,
            round_trip_ms=round_trip_ms,
            last_seen=connection.last_seen,
        )
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent ping timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/diagnostics/profile-readiness",
    dependencies=[Depends(require_control_token)],
)
async def get_profile_readiness(
    agent_id: str, body: ProfileReadinessBody, settings: SettingsDep,
) -> ProfileReadinessResult:
    if not settings.development_profile_readiness_enabled or gateway_profile_policy_error(
        settings, agent_id, body.profile_id, body.tool,
    ) is not None:
        raise HTTPException(status_code=403, detail="profile readiness not authorized")
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "diagnostics.profile_readiness")
    request = ProfileReadinessRequest(
        request_id=uuid.uuid4().hex, agent_id=agent_id, **body.model_dump(),
    )
    future = pending_request(connection, request.request_id)
    try:
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ProfileReadinessResult) or (
            reply.request_id, reply.agent_id, reply.profile_id, reply.tool
        ) != (request.request_id, agent_id, body.profile_id, body.tool):
            raise HTTPException(status_code=502, detail="unexpected profile readiness response")
        if connections.get(agent_id) is not connection:
            raise HTTPException(status_code=503, detail="agent connection changed")
        if not settings.development_profile_readiness_enabled or gateway_profile_policy_error(
            settings, agent_id, body.profile_id, body.tool,
        ) is not None:
            raise HTTPException(status_code=403, detail="profile readiness not authorized")
        try:
            audit_required(
                "profile_readiness_checked", agent_id=agent_id,
                profile_id=body.profile_id, tool=body.tool, state=reply.state,
                python_lookup=reply.python_lookup,
            )
        except (OSError, RuntimeError) as exc:
            raise HTTPException(
                status_code=503, detail="profile readiness audit unavailable",
            ) from exc
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="profile readiness timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request.request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/diagnostics/accelerators",
    dependencies=[Depends(require_control_token)],
)
async def get_accelerator_status(
    agent_id: str, settings: SettingsDep,
) -> AcceleratorStatusResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    try:
        ids = json.loads(settings.accelerator_status_agent_ids_json)
        if not isinstance(ids, list) or not all(isinstance(x, str) for x in ids):
            raise ValueError("invalid status allowlist")
    except (ValueError, TypeError):
        raise HTTPException(status_code=403, detail="accelerator status not authorized") from None
    if not settings.personal_mode or agent_id not in ids:
        raise HTTPException(status_code=403, detail="accelerator status not authorized")
    ollama = settings.ollama_status_enabled and (
        "diagnostics.ollama_status" in connection.capabilities
    )
    nvidia = settings.nvidia_status_enabled and (
        "diagnostics.nvidia_status" in connection.capabilities
    )
    if nvidia:
        enforce_agent_policy(agent_id, ["nvidia-smi"], settings)
    if not (ollama or nvidia):
        raise HTTPException(status_code=409, detail="accelerator status unavailable")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = AcceleratorStatusRequest(
            request_id=request_id, include_ollama=ollama, include_nvidia=nvidia,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, AcceleratorStatusResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        if not ollama:
            reply.ollama = None
        if not nvidia:
            reply.nvidia = None
        audit("accelerator_status", agent_id=agent_id, ollama=ollama, nvidia=nvidia)
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="accelerator status timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/diagnostics/health",
    dependencies=[Depends(require_control_token)],
)
async def get_system_health(agent_id: str, settings: SettingsDep) -> SystemHealthResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = SystemHealthRequest(request_id=request_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, SystemHealthResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent health query timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/diagnostics/port",
    dependencies=[Depends(require_control_token)],
)
async def lookup_agent_port(
    agent_id: str, body: PortLookupBody, settings: SettingsDep
) -> PortLookupResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = PortLookupRequest(request_id=request_id, port=body.port)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PortLookupResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit("port_lookup", agent_id=agent_id, port=body.port, count=len(reply.listeners))
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent port lookup timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/diagnostics/service-logs",
    dependencies=[Depends(require_control_token)],
)
async def get_agent_service_logs(
    agent_id: str, body: ServiceLogsBody, settings: SettingsDep
) -> ServiceLogsResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ServiceLogsRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ServiceLogsResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "service_logs",
            agent_id=agent_id,
            unit=body.unit,
            lines=body.lines,
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent service logs timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/diagnostics/git-status",
    dependencies=[Depends(require_control_token)],
)
async def get_agent_git_status(
    agent_id: str, body: GitStatusBody, settings: SettingsDep
) -> GitStatusResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = GitStatusRequest(request_id=request_id, path=body.path)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, GitStatusResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "git_status",
            agent_id=agent_id,
            path=body.path,
            clean=reply.clean,
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent git status timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.get(
    "/api/v1/agents/{agent_id}/files/roots",
    dependencies=[Depends(require_control_token)],
)
async def list_agent_file_roots(agent_id: str, settings: SettingsDep) -> FileRootListResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileRootListRequest(request_id=request_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileRootListResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file roots timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/list",
    dependencies=[Depends(require_control_token)],
)
async def list_agent_directory(
    agent_id: str, body: DirectoryListBody, settings: SettingsDep
) -> DirectoryListResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = DirectoryListRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, DirectoryListResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "directory_list",
            agent_id=agent_id,
            path=body.path,
            count=len(reply.entries),
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent directory list timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/tree-list",
    dependencies=[Depends(require_control_token)],
)
async def list_agent_directory_tree(
    agent_id: str, body: DirectoryTreeBody, settings: SettingsDep
) -> DirectoryTreeResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.tree_list")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = DirectoryTreeRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, DirectoryTreeResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "directory_tree_list", agent_id=agent_id, path=body.path,
            depth=body.depth, count=len(reply.entries), truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent directory tree list timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/info",
    dependencies=[Depends(require_control_token)],
)
async def get_agent_file_info(
    agent_id: str, body: FileInfoBody, settings: SettingsDep
) -> FileInfoResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileInfoRequest(request_id=request_id, path=body.path)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileInfoResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit("file_info", agent_id=agent_id, path=body.path, kind=reply.kind)
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file info timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/read",
    dependencies=[Depends(require_control_token)],
)
async def read_file(agent_id: str, body: FileReadBody, settings: SettingsDep) -> FileReadResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileReadRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileReadResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit("file_read", agent_id=agent_id, path=body.path, rejected=reply.rejected)
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file read timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/documents/preview",
    dependencies=[Depends(require_control_token)],
)
async def preview_agent_document(
    agent_id: str, body: DocumentPreviewBody, settings: SettingsDep
) -> DocumentPreviewResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "document.preview")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = DocumentPreviewRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 20.0))
        if not isinstance(reply, DocumentPreviewResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "document_preview",
            agent_id=agent_id,
            path=body.path,
            kind=reply.kind,
            page=body.page if reply.kind == "pdf" else None,
            pages_returned=reply.pages_returned if reply.kind == "pdf" else None,
            sheet=body.sheet if reply.kind == "xlsx" else None,
            cell_range=body.cell_range if reply.kind == "xlsx" else None,
            rejected=reply.rejected,
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent document preview timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/documents/docx/replace-text",
    dependencies=[Depends(require_control_token)],
)
async def replace_agent_docx_text(
    agent_id: str, body: DocxTextReplaceBody, settings: SettingsDep
) -> DocumentEditResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "document.edit")
    audit_required(
        "document_edit_requested",
        agent_id=agent_id,
        path=body.path,
        kind="docx",
        operation="replace_text",
        expected_replacements=body.expected_replacements,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = DocxTextReplaceRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 30.0))
        if not isinstance(reply, DocumentEditResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "document_edit",
            agent_id=agent_id,
            path=body.path,
            kind="docx",
            operation="replace_text",
            replacements=reply.replacements,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent DOCX edit timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/documents/xlsx/edit-range",
    dependencies=[Depends(require_control_token)],
)
async def edit_agent_xlsx_range(
    agent_id: str, body: XlsxRangeEditBody, settings: SettingsDep
) -> DocumentEditResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "document.edit")
    audit_required(
        "document_edit_requested",
        agent_id=agent_id,
        path=body.path,
        kind="xlsx",
        operation="edit_range",
        sheet=body.sheet,
        cell_range=body.cell_range,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = XlsxRangeEditRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 30.0))
        if not isinstance(reply, DocumentEditResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "document_edit",
            agent_id=agent_id,
            path=body.path,
            kind="xlsx",
            operation="edit_range",
            sheet=body.sheet,
            cell_range=body.cell_range,
            cells_updated=reply.cells_updated,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent XLSX edit timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/archives/inspect",
    dependencies=[Depends(require_control_token)],
)
async def inspect_agent_archive(
    agent_id: str, body: ArchiveInspectBody, settings: SettingsDep
) -> ArchiveInspectResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "archive.inspect")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ArchiveInspectRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 30.0))
        if not isinstance(reply, ArchiveInspectResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent archive inspection timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/archives/extract",
    dependencies=[Depends(require_control_token)],
)
async def extract_agent_archive(
    agent_id: str, body: ArchiveExtractBody, settings: SettingsDep
) -> ArchiveExtractResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "archive.extract")
    audit_required(
        "archive_extract_requested",
        agent_id=agent_id,
        destination=body.destination,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ArchiveExtractRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 90.0))
        if not isinstance(reply, ArchiveExtractResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "archive_extract",
            agent_id=agent_id,
            destination=body.destination,
            format=reply.format,
            entries=reply.entries,
            total_uncompressed_bytes=reply.total_uncompressed_bytes,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent archive extraction timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/archives/create",
    dependencies=[Depends(require_control_token)],
)
async def create_agent_archive(
    agent_id: str, body: ArchiveCreateBody, settings: SettingsDep
) -> ArchiveCreateResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "archive.create")
    audit_required(
        "archive_create_requested",
        agent_id=agent_id,
        output_path=body.output_path,
        overwrite=body.overwrite,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ArchiveCreateRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 120.0))
        if not isinstance(reply, ArchiveCreateResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "archive_create",
            agent_id=agent_id,
            output_path=body.output_path,
            format=reply.format,
            entries=reply.entries,
            total_uncompressed_bytes=reply.total_uncompressed_bytes,
            archive_bytes=reply.archive_bytes,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent archive creation timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pdf/compose",
    dependencies=[Depends(require_control_token)],
)
async def compose_agent_pdf(
    agent_id: str, body: PdfComposeBody, settings: SettingsDep
) -> PdfComposeResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "pdf.compose")
    audit_required(
        "pdf_compose_requested",
        agent_id=agent_id,
        output_path=body.output_path,
        source_count=len(body.sources),
        overwrite=body.overwrite,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = PdfComposeRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 90.0))
        if not isinstance(reply, PdfComposeResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "pdf_compose",
            agent_id=agent_id,
            output_path=body.output_path,
            source_count=len(body.sources),
            pages_written=reply.pages_written,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PDF composition timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pdf/render",
    dependencies=[Depends(require_control_token)],
)
async def render_agent_pdf(
    agent_id: str, body: PdfRenderBody, settings: SettingsDep
) -> PdfRenderResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "pdf.render")
    audit_required(
        "pdf_render_requested",
        agent_id=agent_id,
        output_path=body.output_path,
        overwrite=body.overwrite,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = PdfRenderRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 105.0))
        if not isinstance(reply, PdfRenderResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "pdf_render",
            agent_id=agent_id,
            output_path=body.output_path,
            pages_written=reply.pages_written,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PDF rendering timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/pdf/rewrite",
    dependencies=[Depends(require_control_token)],
)
async def rewrite_agent_pdf(
    agent_id: str, body: PdfRewriteBody, settings: SettingsDep
) -> PdfRewriteResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "pdf.rewrite")
    audit_required(
        "pdf_rewrite_requested",
        agent_id=agent_id,
        output_path=body.output_path,
        segment_count=len(body.segments),
        markdown_segment_count=sum(
            1 for segment in body.segments if segment.kind == "markdown"
        ),
        overwrite=body.overwrite,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = PdfRewriteRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=max(settings.request_timeout_s, 135.0))
        if not isinstance(reply, PdfRewriteResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "pdf_rewrite",
            agent_id=agent_id,
            output_path=body.output_path,
            segment_count=len(body.segments),
            pages_written=reply.pages_written,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent PDF rewrite timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/images/preview",
    dependencies=[Depends(require_control_token)],
)
async def preview_agent_image(
    agent_id: str, body: ImagePreviewBody, settings: SettingsDep
) -> ImagePreviewResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "image.preview")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ImagePreviewRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ImagePreviewResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "image_preview",
            agent_id=agent_id,
            path=body.path,
            format=reply.format,
            size=reply.size,
            width=reply.width,
            height=reply.height,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent image preview timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/read-binary",
    dependencies=[Depends(require_control_token)],
)
async def read_binary_file(
    agent_id: str, body: BinaryReadBody, settings: SettingsDep
) -> BinaryReadResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.binary_read")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = BinaryReadRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, BinaryReadResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_binary_read",
            agent_id=agent_id,
            path=body.path,
            offset=reply.offset,
            next_offset=reply.next_offset,
            size=reply.size,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent binary file read timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/write-binary",
    dependencies=[Depends(require_control_token)],
)
async def write_binary_file(
    agent_id: str, body: BinaryWriteBody, settings: SettingsDep
) -> BinaryWriteResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.binary_write")
    audit_required(
        "file_binary_write_requested",
        agent_id=agent_id,
        path=body.path,
        overwrite=body.overwrite,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = BinaryWriteRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, BinaryWriteResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_binary_write",
            agent_id=agent_id,
            path=body.path,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent binary file write timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/windows/move-plan",
    dependencies=[Depends(require_control_token)],
)
async def get_windows_file_move_plan(
    agent_id: str, body: WindowsFileMovePlanBody, settings: SettingsDep,
) -> WindowsFileMovePlanResult:
    if not settings.personal_mode:
        raise HTTPException(status_code=403, detail="file move planning requires personal mode")
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.windows_move_plan")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = WindowsFileMovePlanRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.transfer_request_timeout_s)
        if not isinstance(reply, WindowsFileMovePlanResult) or (
            reply.request_id != request_id or reply.source != body.source
            or reply.destination != body.destination
            or (not reply.rejected and reply.plan_sha256 is None)
        ):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit("windows_file_move_plan_read", agent_id=agent_id, rejected=reply.rejected)
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="move planning timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/directories/windows/plan",
    dependencies=[Depends(require_control_token)],
)
async def get_windows_directory_plan(
    agent_id: str, body: WindowsDirectoryPlanBody, settings: SettingsDep,
) -> WindowsDirectoryPlanResult:
    if not settings.personal_mode:
        raise HTTPException(status_code=403, detail="directory planning requires personal mode")
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.windows_directory_plan")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = WindowsDirectoryPlanRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.transfer_request_timeout_s)
        if not isinstance(reply, WindowsDirectoryPlanResult) or (
            reply.request_id != request_id or reply.operation != body.operation
            or reply.path != body.path or reply.destination != body.destination
            or (not reply.rejected and reply.plan_sha256 is None)
        ):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "windows_directory_plan_read", agent_id=agent_id,
            operation=body.operation, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="directory planning timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.get(
    "/api/v1/agents/{agent_id}/files/replacement/{transaction_id}",
    dependencies=[Depends(require_control_token)],
)
async def get_file_replacement_status(
    agent_id: str, transaction_id: str, settings: SettingsDep,
) -> ReplacementStatusResult:
    validate_command_session_id(transaction_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.replacement.status")
    if not re.fullmatch(r"[0-9a-f]{32}", transaction_id):
        raise HTTPException(status_code=422, detail="invalid replacement transaction ID")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ReplacementStatusRequest(
            request_id=request_id, transaction_id=transaction_id,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.transfer_request_timeout_s)
        if not isinstance(reply, ReplacementStatusResult) or (
            reply.transaction_id != transaction_id
        ):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "replacement_status_read", agent_id=agent_id,
            transaction_id=transaction_id, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="replacement status timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/directories/windows/intent",
    dependencies=[Depends(require_control_token)],
)
async def request_windows_directory_intent(
    agent_id: str, body: WindowsDirectoryIntentBody, settings: SettingsDep,
) -> WindowsDirectoryIntentResult:
    if not settings.personal_mode:
        raise HTTPException(status_code=403, detail="directory intent requires personal mode")
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.windows_directory_intent")
    target = directory_intent_approval_target(body.plan_sha256)
    try:
        grant = await approval_store().consume(
            approval_id=body.approval_id, secret=body.approval_secret, agent_id=agent_id,
            operation="filesystem.windows_directory.intent", target=target,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    audit_required(
        "approval_consumed", approval_id=grant.approval_id, agent_id=agent_id,
        operation=grant.operation, target=grant.target,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = WindowsDirectoryIntentRequest(
            request_id=request_id, operation=body.operation, path=body.path,
            destination=body.destination, plan_sha256=body.plan_sha256, approved_intent=True,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.transfer_request_timeout_s)
        if not isinstance(reply, WindowsDirectoryIntentResult) or (
            reply.request_id != request_id
            or (reply.recorded and (
                reply.rejected or reply.intent_id != request_id
                or reply.plan_sha256 != body.plan_sha256 or reply.expires_at is None
            ))
        ):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "windows_directory_intent_recorded", agent_id=agent_id,
            intent_id=reply.intent_id, recorded=reply.recorded, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(
            status_code=504, detail="intent outcome uncertain; inspect local journal",
        ) from exc
    except ConnectionError as exc:
        raise HTTPException(
            status_code=503, detail="agent disconnected; inspect local journal",
        ) from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/replacement/commit-intent",
    dependencies=[Depends(require_control_token)],
)
async def request_file_replacement_commit_intent(
    agent_id: str, body: ReplacementCommitIntentBody, settings: SettingsDep,
) -> ReplacementCommitIntentResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.replacement.commit_intent")
    target = replacement_commit_approval_target(body.binding_sha256)
    try:
        grant = await approval_store().consume(
            approval_id=body.approval_id, secret=body.approval_secret,
            agent_id=agent_id, operation="file.replacement.commit", target=target,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    audit_required(
        "approval_consumed", approval_id=grant.approval_id, agent_id=agent_id,
        operation=grant.operation, target=grant.target,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ReplacementCommitIntentRequest(
            request_id=request_id, transaction_id=body.transaction_id,
            binding_sha256=body.binding_sha256, approved_intent=True,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.transfer_request_timeout_s)
        if not isinstance(reply, ReplacementCommitIntentResult) or (
            reply.transaction_id != body.transaction_id
            or (reply.recorded and reply.binding_sha256 != body.binding_sha256)
        ):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "replacement_commit_intent_recorded", agent_id=agent_id,
            transaction_id=body.transaction_id, recorded=reply.recorded,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(
            status_code=504, detail="intent outcome uncertain; inspect local journal",
        ) from exc
    except ConnectionError as exc:
        raise HTTPException(
            status_code=503, detail="agent disconnected; inspect local journal",
        ) from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/replacement/prepare",
    dependencies=[Depends(require_control_token)],
)
async def prepare_file_replacement(
    agent_id: str, body: ReplacementPrepareBody, settings: SettingsDep,
) -> ReplacementPrepareResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.replacement.prepare")
    try:
        data = base64.b64decode(body.data_base64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise HTTPException(status_code=422, detail="invalid replacement data") from exc
    if (
        body.expected_sha256 == body.sha256 or len(data) != body.size
        or hashlib.sha256(data).hexdigest() != body.sha256
    ):
        raise HTTPException(status_code=422, detail="replacement content mismatch")
    target = replacement_prepare_approval_target(
        body.path, body.expected_sha256, body.sha256, body.size,
    )
    try:
        grant = await approval_store().consume(
            approval_id=body.approval_id, secret=body.approval_secret,
            agent_id=agent_id, operation="file.replacement.prepare", target=target,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    audit_required(
        "approval_consumed", approval_id=grant.approval_id, agent_id=agent_id,
        operation=grant.operation, target=grant.target,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ReplacementPrepareRequest(
            request_id=request_id, approved_prepare=True,
            **body.model_dump(exclude={"approval_id", "approval_secret"}),
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s,
        )
        if not isinstance(reply, ReplacementPrepareResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "replacement_prepared", agent_id=agent_id, target=target,
            transaction_id=reply.transaction_id, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(
            status_code=504, detail="preparation outcome uncertain; inspect local journal",
        ) from exc
    except ConnectionError as exc:
        raise HTTPException(
            status_code=503, detail="agent disconnected; inspect local journal",
        ) from exc
    finally:
        connection.pending.pop(request_id, None)


async def _verified_edit_proposal(agent_id: str, body: ExactTextEditBody, settings: Settings):
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.replacement.prepare")
    require_agent_capability(connection, "file.read")
    snapshot = await read_file(
        agent_id, FileReadBody(path=body.path, max_bytes=MAX_EDIT_BYTES), settings,
    )
    if connections.get(agent_id) is not connection:
        raise HTTPException(status_code=503, detail="agent connection changed")
    try:
        proposal = exact_edit_proposal(body, snapshot)
    except (ValueError, UnicodeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return snapshot.request_id, proposal


@app.post(
    "/api/v1/agents/{agent_id}/files/replacement/preview-text-edit",
    dependencies=[Depends(require_control_token)],
)
async def preview_exact_text_edit(
    agent_id: str, body: ExactTextEditBody, settings: SettingsDep,
) -> ExactTextEditPreview:
    request_id, proposal = await _verified_edit_proposal(agent_id, body, settings)
    return ExactTextEditPreview(
        request_id=request_id, expected_sha256=proposal.expected_sha256,
        sha256=proposal.sha256, size=proposal.size, replacements=body.expected_replacements,
        approval_target=replacement_prepare_approval_target(
            proposal.path, proposal.expected_sha256, proposal.sha256, proposal.size,
        ),
    )


@app.post(
    "/api/v1/agents/{agent_id}/files/replacement/prepare-text-edit",
    dependencies=[Depends(require_control_token)],
)
async def prepare_exact_text_edit(
    agent_id: str, body: ExactTextEditPrepareBody, settings: SettingsDep,
) -> ReplacementPrepareResult:
    _, proposal = await _verified_edit_proposal(agent_id, body, settings)
    return await prepare_file_replacement(
        agent_id, ReplacementPrepareBody(
            **proposal.model_dump(), approval_id=body.approval_id,
            approval_secret=body.approval_secret,
        ), settings,
    )


@app.post(
    "/api/v1/agents/{agent_id}/files/transfers/upload",
    dependencies=[Depends(require_control_token)],
)
async def start_upload_transfer(
    agent_id: str, body: UploadStartBody, settings: SettingsDep
) -> UploadStartResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    approved_create = "file.transfer_upload_approved_create" in connection.capabilities
    if approved_create:
        if body.overwrite or body.expected_sha256 is not None or body.size > 16 * 1048576:
            raise HTTPException(
                status_code=403, detail="approved upload is create-only and bounded",
            )
        if body.approval_id is None or body.approval_secret is None:
            raise HTTPException(status_code=403, detail="upload approval is required")
        target = upload_create_approval_target(body.path, body.size, body.sha256)
        try:
            grant = await approval_store().consume(
                approval_id=body.approval_id, secret=body.approval_secret,
                agent_id=agent_id, operation="file.upload.create", target=target,
            )
        except ApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        audit_required(
            "approval_consumed", approval_id=grant.approval_id, agent_id=agent_id,
            operation=grant.operation, target=grant.target,
        )
    else:
        require_agent_capability(connection, "file.transfer_upload")
    session_id = uuid.uuid4().hex
    request_id = uuid.uuid4().hex
    audit_required(
        "file_upload_started_requested",
        agent_id=agent_id,
        session_id=session_id,
        path=body.path,
        size=body.size,
        overwrite=body.overwrite,
    )
    future = pending_request(connection, request_id)
    try:
        request = UploadStartRequest(
            request_id=request_id, session_id=session_id,
            approved_create=approved_create,
            **body.model_dump(exclude={"approval_id", "approval_secret"}),
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s
        )
        if not isinstance(reply, UploadStartResult) or reply.session_id != session_id:
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_upload_started",
            agent_id=agent_id,
            session_id=session_id,
            path=body.path,
            size=reply.size,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent upload start timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/transfers/{session_id}/upload-chunk",
    dependencies=[Depends(require_control_token)],
)
async def upload_transfer_chunk(
    agent_id: str,
    session_id: str,
    body: UploadChunkBody,
    settings: SettingsDep,
) -> UploadChunkResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if "file.transfer_upload_approved_create" not in connection.capabilities:
        require_agent_capability(connection, "file.transfer_upload")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = UploadChunkRequest(
            request_id=request_id, session_id=session_id, **body.model_dump()
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s
        )
        if not isinstance(reply, UploadChunkResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_upload_chunk",
            agent_id=agent_id,
            session_id=session_id,
            offset=body.offset,
            bytes_accepted=reply.bytes_accepted,
            received=reply.received,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent upload chunk timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/transfers/{session_id}/finish-upload",
    dependencies=[Depends(require_control_token)],
)
async def finish_upload_transfer(
    agent_id: str, session_id: str, settings: SettingsDep
) -> UploadFinishResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if "file.transfer_upload_approved_create" not in connection.capabilities:
        require_agent_capability(connection, "file.transfer_upload")
    audit_required(
        "file_upload_finish_requested",
        agent_id=agent_id,
        session_id=session_id,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = UploadFinishRequest(request_id=request_id, session_id=session_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s
        )
        if not isinstance(reply, UploadFinishResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_upload_finished",
            agent_id=agent_id,
            session_id=session_id,
            path=reply.path,
            size=reply.size,
            committed=reply.committed,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent upload finish timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/create-approved-text",
    dependencies=[Depends(require_control_token)],
)
async def create_approved_text_file(
    agent_id: str, body: ApprovedTextCreateBody, settings: SettingsDep,
) -> UploadFinishResult:
    """Compose the existing approved create-only transfer, never a legacy upload."""
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.transfer_upload_approved_create")
    try:
        data = body.content.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise HTTPException(status_code=422, detail="invalid UTF-8 text") from exc
    if len(data) > 262_144:
        raise HTTPException(status_code=422, detail="text exceeds 256 KiB UTF-8 limit")
    digest = hashlib.sha256(data).hexdigest()
    started = await start_upload_transfer(
        agent_id, UploadStartBody(
            path=body.path, size=len(data), sha256=digest,
            approval_id=body.approval_id, approval_secret=body.approval_secret,
        ), settings,
    )
    if started.rejected:
        return UploadFinishResult(
            request_id=started.request_id, session_id=started.session_id,
            rejected=True, error=started.error or "approved create start rejected",
        )
    sid = started.session_id
    finish_attempted = False

    def require_same_connection() -> None:
        if connections.get(agent_id) is not connection:
            raise HTTPException(
                status_code=503, detail="agent connection changed; no create retry",
            )

    try:
        require_same_connection()
        if (
            started.size != len(data) or started.sha256 != digest
            or started.received != 0 or started.chunk_size < len(data)
        ):
            raise HTTPException(status_code=502, detail="unexpected create start response")
        if data:
            chunk = await upload_transfer_chunk(
                agent_id, sid, UploadChunkBody(
                    offset=0, data_base64=base64.b64encode(data).decode("ascii"),
                ), settings,
            )
            if (
                chunk.rejected or chunk.session_id != sid or chunk.offset != 0
                or chunk.received != len(data) or chunk.bytes_accepted != len(data)
                or not chunk.complete
            ):
                raise HTTPException(status_code=409, detail="approved create chunk not accepted")
        require_same_connection()
        finish_attempted = True
        try:
            result = await finish_upload_transfer(agent_id, sid, settings)
        except HTTPException as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail=f"create finish not confirmed; inspect target and session {sid}",
            ) from exc
        if result.session_id != sid or (
            result.committed and (
                result.rejected or result.size != len(data) or result.sha256 != digest
            )
        ):
            raise HTTPException(
                status_code=502,
                detail=f"unexpected create finish; inspect target and session {sid}",
            )
        return result
    finally:
        # Before finish only: abandon a known stage, without retrying any write.
        # After a finish attempt the outcome may be uncertain; reconcile read-only.
        if not finish_attempted and connections.get(agent_id) is connection:
            try:
                await close_transfer(agent_id, sid, settings)
            except Exception:
                # Existing transfer expiry/disconnect cleanup remains in force.
                pass


@app.post(
    "/api/v1/agents/{agent_id}/files/transfers/download",
    dependencies=[Depends(require_control_token)],
)
async def start_download_transfer(
    agent_id: str, body: DownloadStartBody, settings: SettingsDep
) -> DownloadStartResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.transfer_download")
    session_id = uuid.uuid4().hex
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = DownloadStartRequest(
            request_id=request_id, session_id=session_id, **body.model_dump()
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s
        )
        if not isinstance(reply, DownloadStartResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_download_started",
            agent_id=agent_id,
            session_id=session_id,
            path=body.path,
            size=reply.size,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent download start timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/transfers/{session_id}/download-chunk",
    dependencies=[Depends(require_control_token)],
)
async def download_transfer_chunk(
    agent_id: str,
    session_id: str,
    body: DownloadChunkBody,
    settings: SettingsDep,
) -> DownloadChunkResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.transfer_download")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = DownloadChunkRequest(
            request_id=request_id, session_id=session_id, **body.model_dump()
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s
        )
        if not isinstance(reply, DownloadChunkResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_download_chunk",
            agent_id=agent_id,
            session_id=session_id,
            offset=reply.offset,
            next_offset=reply.next_offset,
            size=reply.size,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent download chunk timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.get(
    "/api/v1/agents/{agent_id}/files/transfers/{session_id}",
    dependencies=[Depends(require_control_token)],
)
async def transfer_status(
    agent_id: str, session_id: str, settings: SettingsDep
) -> TransferStatusResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not {
        "file.transfer_upload", "file.transfer_upload_approved_create", "file.transfer_download",
    }.intersection(
        connection.capabilities
    ):
        raise HTTPException(status_code=409, detail="agent does not advertise file transfer")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = TransferStatusRequest(request_id=request_id, session_id=session_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s
        )
        if not isinstance(reply, TransferStatusResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent transfer status timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/transfers/{session_id}/close",
    dependencies=[Depends(require_control_token)],
)
async def close_transfer(
    agent_id: str, session_id: str, settings: SettingsDep
) -> TransferCloseResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not {
        "file.transfer_upload", "file.transfer_upload_approved_create", "file.transfer_download",
    }.intersection(
        connection.capabilities
    ):
        raise HTTPException(status_code=409, detail="agent does not advertise file transfer")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = TransferCloseRequest(request_id=request_id, session_id=session_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(
            future, timeout=settings.transfer_request_timeout_s
        )
        if not isinstance(reply, TransferCloseResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_transfer_closed",
            agent_id=agent_id,
            session_id=session_id,
            kind=reply.kind,
            closed=reply.closed,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent transfer close timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/read-lines",
    dependencies=[Depends(require_control_token)],
)
async def read_file_lines(
    agent_id: str, body: FileLineReadBody, settings: SettingsDep
) -> FileLineReadResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.read_lines")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileLineReadRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileLineReadResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_read_lines", agent_id=agent_id, path=body.path,
            start_line=reply.start_line, next_line=reply.next_line, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent line file read timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/tail",
    dependencies=[Depends(require_control_token)],
)
async def tail_file(
    agent_id: str, body: FileTailBody, settings: SettingsDep
) -> FileTailResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.tail")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileTailRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileTailResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_tail", agent_id=agent_id, path=body.path,
            lines_returned=reply.lines_returned, scanned_bytes=reply.scanned_bytes,
            truncated=reply.truncated, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file tail timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/read-many",
    dependencies=[Depends(require_control_token)],
)
async def read_many_files(
    agent_id: str, body: FileReadManyBody, settings: SettingsDep
) -> FileReadManyResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.read_many")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileReadManyRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileReadManyResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_read_many",
            agent_id=agent_id,
            requested_count=reply.requested_count,
            returned_count=len(reply.files),
            total_bytes=reply.total_bytes,
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent multi-file read timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/write",
    dependencies=[Depends(require_control_token)],
)
async def write_file(agent_id: str, body: FileWriteBody, settings: SettingsDep) -> FileWriteResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    audit_required(
        "file_write_requested",
        agent_id=agent_id,
        path=body.path,
        overwrite=body.overwrite,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileWriteRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileWriteResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_write",
            agent_id=agent_id,
            path=body.path,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file write timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/append",
    dependencies=[Depends(require_control_token)],
)
async def append_file(
    agent_id: str, body: FileAppendBody, settings: SettingsDep
) -> FileAppendResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.append")
    audit_required("file_append_requested", agent_id=agent_id, path=body.path)
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileAppendRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileAppendResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_append", agent_id=agent_id, path=body.path,
            bytes_appended=reply.bytes_appended, size=reply.size, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file append timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/edit",
    dependencies=[Depends(require_control_token)],
)
async def edit_file(agent_id: str, body: FileEditBody, settings: SettingsDep) -> FileEditResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "file.edit")
    audit_required(
        "file_edit_requested",
        agent_id=agent_id,
        path=body.path,
        replace_all=body.replace_all,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileEditRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileEditResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_edit",
            agent_id=agent_id,
            path=body.path,
            replacements=reply.replacements,
            bytes_written=reply.bytes_written,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file edit timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/search",
    dependencies=[Depends(require_control_token)],
)
async def search_agent_files(
    agent_id: str, body: FileSearchBody, settings: SettingsDep
) -> FileSearchResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.search")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileSearchRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileSearchResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_search",
            agent_id=agent_id,
            root=body.root,
            mode=body.mode,
            result_count=len(reply.matches),
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent file search timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/search/sessions",
    dependencies=[Depends(require_control_token)],
)
async def start_file_search_session(
    agent_id: str, body: FileSearchSessionStartBody, settings: SettingsDep
) -> FileSearchSessionPage:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.search_session")
    request_id = uuid.uuid4().hex
    session_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileSearchSessionStartRequest(
            request_id=request_id, session_id=session_id, **body.model_dump()
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileSearchSessionPage):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_search_session_started",
            agent_id=agent_id,
            session_id=session_id,
            root=body.root,
            mode=body.mode,
            returned_count=reply.returned_count,
            remaining=reply.remaining,
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent search session start timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.get(
    "/api/v1/agents/{agent_id}/files/search/sessions",
    dependencies=[Depends(require_control_token)],
)
async def list_file_search_sessions(
    agent_id: str, settings: SettingsDep
) -> FileSearchSessionListResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.search_session")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileSearchSessionListRequest(request_id=request_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileSearchSessionListResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent search session list timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/search/sessions/{session_id}/more",
    dependencies=[Depends(require_control_token)],
)
async def more_file_search_session(
    agent_id: str,
    session_id: str,
    body: FileSearchSessionMoreBody,
    settings: SettingsDep,
) -> FileSearchSessionPage:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.search_session")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileSearchSessionMoreRequest(
            request_id=request_id,
            session_id=session_id,
            offset=body.offset,
            limit=body.limit,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileSearchSessionPage):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent search session read timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/search/sessions/{session_id}/stop",
    dependencies=[Depends(require_control_token)],
)
async def stop_file_search_session(
    agent_id: str, session_id: str, settings: SettingsDep
) -> FileSearchSessionStopResult:
    validate_command_session_id(session_id)
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.search_session")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = FileSearchSessionStopRequest(request_id=request_id, session_id=session_id)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, FileSearchSessionStopResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "file_search_session_stopped",
            agent_id=agent_id,
            session_id=session_id,
            stopped=reply.stopped,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent search session stop timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


async def _mutate_agent_path(
    agent_id: str,
    operation: str,
    body: PathMutationBody,
    settings: Settings,
) -> PathMutationResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.mutate")
    audit_required(
        "path_mutation_requested",
        agent_id=agent_id,
        operation=operation,
        path=body.path,
        destination=body.destination,
        overwrite=body.overwrite,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = PathMutationRequest(
            request_id=request_id,
            operation=operation,
            **body.model_dump(),
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, PathMutationResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "path_mutation",
            agent_id=agent_id,
            operation=operation,
            path=body.path,
            destination=body.destination,
            changed=reply.changed,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent path mutation timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/mkdir",
    dependencies=[Depends(require_control_token)],
)
async def create_agent_directory(
    agent_id: str, body: PathMutationBody, settings: SettingsDep
) -> PathMutationResult:
    return await _mutate_agent_path(agent_id, "mkdir", body, settings)


@app.post(
    "/api/v1/agents/{agent_id}/files/copy",
    dependencies=[Depends(require_control_token)],
)
async def copy_agent_path(
    agent_id: str, body: PathMutationBody, settings: SettingsDep
) -> PathMutationResult:
    return await _mutate_agent_path(agent_id, "copy", body, settings)


@app.post(
    "/api/v1/agents/{agent_id}/files/move",
    dependencies=[Depends(require_control_token)],
)
async def move_agent_path(
    agent_id: str, body: PathMutationBody, settings: SettingsDep
) -> PathMutationResult:
    return await _mutate_agent_path(agent_id, "move", body, settings)


@app.post(
    "/api/v1/agents/{agent_id}/files/delete",
    dependencies=[Depends(require_control_token)],
)
async def delete_agent_path(
    agent_id: str, body: PathMutationBody, settings: SettingsDep
) -> PathMutationResult:
    return await _mutate_agent_path(agent_id, "delete", body, settings)


@app.post(
    "/api/v1/agents/{agent_id}/files/tree/inspect",
    dependencies=[Depends(require_control_token)],
)
async def inspect_agent_tree(
    agent_id: str, body: TreeInspectBody, settings: SettingsDep
) -> TreeInspectResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.tree")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = TreeInspectRequest(request_id=request_id, **body.model_dump())
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, TreeInspectResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "tree_inspected",
            agent_id=agent_id,
            path=body.path,
            entries=reply.entries,
            total_bytes=reply.total_bytes,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent tree inspection timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


async def _mutate_agent_tree(
    agent_id: str,
    operation: str,
    body: TreeMutationBody,
    settings: Settings,
) -> TreeMutationResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "filesystem.tree_mutate")
    audit_required(
        "tree_mutation_requested",
        agent_id=agent_id,
        operation=operation,
        path=body.path,
        destination=body.destination,
        max_entries=body.max_entries,
        max_total_bytes=body.max_total_bytes,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = TreeMutationRequest(
            request_id=request_id,
            operation=operation,
            **body.model_dump(),
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, TreeMutationResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "tree_mutation",
            agent_id=agent_id,
            operation=operation,
            path=body.path,
            destination=body.destination,
            entries=reply.entries,
            total_bytes=reply.total_bytes,
            changed=reply.changed,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent tree mutation timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/files/tree/copy",
    dependencies=[Depends(require_control_token)],
)
async def copy_agent_tree(
    agent_id: str, body: TreeMutationBody, settings: SettingsDep
) -> TreeMutationResult:
    return await _mutate_agent_tree(agent_id, "copy_tree", body, settings)


@app.post(
    "/api/v1/agents/{agent_id}/files/tree/delete",
    dependencies=[Depends(require_control_token)],
)
async def delete_agent_tree(
    agent_id: str, body: TreeMutationBody, settings: SettingsDep
) -> TreeMutationResult:
    return await _mutate_agent_tree(agent_id, "delete_tree", body, settings)


@app.post(
    "/api/v1/agents/{agent_id}/processes",
    dependencies=[Depends(require_control_token)],
)
async def process_list(
    agent_id: str, body: ProcessListBody, settings: SettingsDep
) -> ProcessListResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ProcessListRequest(request_id=request_id, limit=body.limit)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ProcessListResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "process_list",
            agent_id=agent_id,
            count=len(reply.processes),
            truncated=reply.truncated,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent process list timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/processes/info",
    dependencies=[Depends(require_control_token)],
)
async def get_process_info(
    agent_id: str, body: ProcessInfoBody, settings: SettingsDep
) -> ProcessInfoResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "process.info")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ProcessInfoRequest(request_id=request_id, pid=body.pid)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ProcessInfoResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "process_info",
            agent_id=agent_id,
            pid=body.pid,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent process info timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/macos/control",
    dependencies=[Depends(require_control_token)],
)
async def control_launchd_service(
    agent_id: str, body: LaunchdControlBody, settings: SettingsDep,
) -> LaunchdControlResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not (
        settings.personal_mode and settings.macos_launchd_read_enabled
        and settings.macos_launchd_control_enabled
    ):
        raise HTTPException(status_code=403, detail="macOS launchd control disabled")
    try:
        allowed = settings.macos_launchd_control_services
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="invalid launchd policy") from exc
    if (body.domain, body.label) not in allowed:
        raise HTTPException(status_code=403, detail="service is not allowlisted")
    if not (connection.platform or "").lower().startswith(("macos-", "darwin-")):
        raise HTTPException(status_code=409, detail="launchd requires a macOS Agent")
    require_agent_capability(connection, "service.control_macos_launchd")
    operation = f"service.macos_launchd.{body.action}"
    target = launchd_control_target(
        body.domain, body.label, body.action, body.expected_state, body.expected_pid,
    )
    try:
        grant = await approval_store().consume(
            approval_id=body.approval_id, secret=body.approval_secret,
            agent_id=agent_id, operation=operation, target=target,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    audit_required(
        "approval_consumed", approval_id=grant.approval_id,
        agent_id=agent_id, operation=operation, target=target,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    identity = dict(
        request_id=request_id, label=body.label, domain=body.domain, action=body.action,
    )
    try:
        request = LaunchdControlRequest(
            **identity, expected_state=body.expected_state,
            expected_pid=body.expected_pid, approved=True,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if (
            not isinstance(reply, LaunchdControlResult)
            or reply.request_id != request_id or reply.label != body.label
            or reply.domain != body.domain or reply.action != body.action
            or (reply.outcome == "completed" and (
                reply.initial_state != body.expected_state or reply.initial_pid != body.expected_pid
            ))
        ):
            reply = LaunchdControlResult(**identity, outcome="uncertain", error="uncertain")
    except (TimeoutError, ConnectionError, RuntimeError, OSError):
        reply = LaunchdControlResult(**identity, outcome="uncertain", error="uncertain")
    finally:
        connection.pending.pop(request_id, None)
    audit_required(
        "launchd_service_control", agent_id=agent_id, operation=operation,
        target=target, outcome=reply.outcome, dispatched=reply.dispatched,
    )
    return reply


@app.post(
    "/api/v1/agents/{agent_id}/services/macos/config",
    dependencies=[Depends(require_control_token)],
)
async def get_launchd_service_config(
    agent_id: str, body: LaunchdConfigBody, settings: SettingsDep,
) -> LaunchdConfigResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not (
        settings.personal_mode and settings.macos_launchd_read_enabled
        and settings.macos_launchd_config_enabled
    ):
        raise HTTPException(status_code=403, detail="macOS launchd configuration disabled")
    if not (connection.platform or "").lower().startswith(("macos-", "darwin-")):
        raise HTTPException(status_code=409, detail="launchd requires a macOS Agent")
    require_agent_capability(connection, "service.config_macos_launchd")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = LaunchdConfigRequest(
            request_id=request_id, label=body.label, domain=body.domain,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if (
            not isinstance(reply, LaunchdConfigResult)
            or reply.request_id != request_id or reply.label != body.label
            or reply.domain != body.domain
        ):
            raise HTTPException(status_code=502, detail="unexpected launchd config response")
        audit(
            "launchd_config_read", agent_id=agent_id, domain=body.domain,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent launchd config timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/macos/list",
    dependencies=[Depends(require_control_token)],
)
async def get_launchd_services(
    agent_id: str, body: LaunchdListBody, settings: SettingsDep,
) -> LaunchdListResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not (
        settings.personal_mode and settings.macos_launchd_read_enabled
        and settings.macos_launchd_list_enabled
    ):
        raise HTTPException(status_code=403, detail="macOS launchd listing disabled")
    if not (connection.platform or "").lower().startswith(("macos-", "darwin-")):
        raise HTTPException(status_code=409, detail="launchd requires a macOS Agent")
    require_agent_capability(connection, "service.list_macos_launchd")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = LaunchdListRequest(
            request_id=request_id, domain=body.domain, limit=body.limit,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if (
            not isinstance(reply, LaunchdListResult)
            or reply.request_id != request_id or reply.domain != body.domain
            or len(reply.services) > body.limit
        ):
            raise HTTPException(status_code=502, detail="unexpected launchd list response")
        audit(
            "launchd_list_read", agent_id=agent_id, domain=body.domain,
            count=len(reply.services), truncated=reply.truncated,
            unparsed=reply.unparsed, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent launchd list timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/macos/status",
    dependencies=[Depends(require_control_token)],
)
async def get_launchd_service_status(
    agent_id: str, body: LaunchdStatusBody, settings: SettingsDep,
) -> LaunchdStatusResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not (settings.personal_mode and settings.macos_launchd_read_enabled):
        raise HTTPException(status_code=403, detail="macOS launchd inspection disabled")
    if not (connection.platform or "").lower().startswith(("macos-", "darwin-")):
        raise HTTPException(status_code=409, detail="launchd requires a macOS Agent")
    require_agent_capability(connection, "service.status_macos_launchd")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = LaunchdStatusRequest(
            request_id=request_id, label=body.label, domain=body.domain,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if (
            not isinstance(reply, LaunchdStatusResult)
            or reply.request_id != request_id or reply.label != body.label
            or reply.domain != body.domain
        ):
            raise HTTPException(status_code=502, detail="unexpected launchd response")
        audit(
            "launchd_status_read", agent_id=agent_id, domain=body.domain,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent launchd query timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/windows/config",
    dependencies=[Depends(require_control_token)],
)
async def get_windows_service_config(
    agent_id: str, body: WindowsServiceConfigBody, settings: SettingsDep,
) -> WindowsServiceConfigResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not (
        settings.personal_mode and settings.windows_scm_read_enabled
        and settings.windows_scm_config_enabled
    ):
        raise HTTPException(status_code=403, detail="Windows SCM configuration disabled")
    require_agent_capability(connection, "service.config_windows_scm")
    if not (connection.platform or "").lower().startswith("windows"):
        raise HTTPException(status_code=409, detail="Windows SCM requires a Windows Agent")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = WindowsServiceConfigRequest(request_id=request_id, name=body.name)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if (
            not isinstance(reply, WindowsServiceConfigResult)
            or reply.request_id != request_id or reply.name != body.name
            or (reply.configuration is not None and reply.configuration.name != body.name)
        ):
            raise HTTPException(status_code=502, detail="unexpected agent SCM config response")
        audit("windows_service_config_read", agent_id=agent_id, rejected=reply.rejected)
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent SCM config timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/windows/list",
    dependencies=[Depends(require_control_token)],
)
async def get_windows_services(
    agent_id: str, body: WindowsServiceListBody, settings: SettingsDep,
) -> WindowsServiceListResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not settings.personal_mode or not settings.windows_scm_read_enabled:
        raise HTTPException(status_code=403, detail="Windows SCM inspection disabled by Gateway")
    require_agent_capability(connection, "service.list_windows_scm")
    if not (connection.platform or "").lower().startswith("windows"):
        raise HTTPException(status_code=409, detail="Windows SCM requires a Windows Agent")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = WindowsServiceListRequest(request_id=request_id, limit=body.limit)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if (
            not isinstance(reply, WindowsServiceListResult)
            or reply.request_id != request_id or len(reply.services) > body.limit
        ):
            raise HTTPException(status_code=502, detail="unexpected agent service list response")
        audit(
            "windows_services_listed", agent_id=agent_id, count=len(reply.services),
            truncated=reply.truncated, rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent SCM list timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/status",
    dependencies=[Depends(require_control_token)],
)
async def get_service_status(
    agent_id: str, body: ServiceStatusBody, settings: SettingsDep
) -> ServiceStatusResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = ServiceStatusRequest(request_id=request_id, unit=body.unit)
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ServiceStatusResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "service_status",
            agent_id=agent_id,
            unit=body.unit,
            active_state=reply.active_state,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent service status timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/processes/terminate",
    dependencies=[Depends(require_control_token)],
)
async def terminate_agent_process(
    agent_id: str, body: ProcessTerminateBody, settings: SettingsDep
) -> ProcessTerminateResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    target = process_approval_target(body.pid, body.expected_create_time_ms)
    try:
        grant = await approval_store().consume(
            approval_id=body.approval_id,
            secret=body.approval_secret,
            agent_id=agent_id,
            operation="process.terminate",
            target=target,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    audit_required(
        "approval_consumed",
        approval_id=grant.approval_id,
        agent_id=agent_id,
        operation=grant.operation,
        target=grant.target,
    )
    try:
        request = ProcessTerminateRequest(
            request_id=request_id,
            pid=body.pid,
            expected_create_time_ms=body.expected_create_time_ms,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ProcessTerminateResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit("process_terminate", agent_id=agent_id, pid=body.pid, rejected=reply.rejected)
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent process terminate timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/processes/signal",
    dependencies=[Depends(require_control_token)],
)
async def signal_agent_process(
    agent_id: str, body: ProcessSignalBody, settings: SettingsDep
) -> ProcessSignalResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    require_agent_capability(connection, "process.signal")
    has_approval_id = body.approval_id is not None
    has_approval_secret = body.approval_secret is not None
    if has_approval_id != has_approval_secret:
        raise HTTPException(
            status_code=422,
            detail="both process approval fields are required together",
        )

    target = process_approval_target(body.pid, body.expected_create_time_ms)
    operation = process_signal_approval_operation(body.signal)
    approval_required = not settings.personal_mode or settings.personal_process_approval_required
    grant = None
    if approval_required or has_approval_id:
        if body.approval_id is None or body.approval_secret is None:
            raise HTTPException(status_code=403, detail="process signal approval is required")
        try:
            grant = await approval_store().consume(
                approval_id=body.approval_id,
                secret=body.approval_secret,
                agent_id=agent_id,
                operation=operation,
                target=target,
            )
        except ApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    if grant is not None:
        audit_required(
            "approval_consumed",
            approval_id=grant.approval_id,
            agent_id=agent_id,
            operation=grant.operation,
            target=grant.target,
        )
    else:
        audit_required(
            "process_signal_personal_approval_bypassed",
            agent_id=agent_id,
            operation=operation,
            target=target,
        )
    audit_required(
        "process_signal_requested",
        agent_id=agent_id,
        pid=body.pid,
        signal=body.signal,
    )
    try:
        request = ProcessSignalRequest(
            request_id=request_id,
            pid=body.pid,
            expected_create_time_ms=body.expected_create_time_ms,
            signal=body.signal,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ProcessSignalResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "process_signal",
            agent_id=agent_id,
            pid=body.pid,
            signal=body.signal,
            signal_sent=reply.signal_sent,
            exited=reply.exited,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent process signal timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/windows/control",
    dependencies=[Depends(require_control_token)],
)
async def control_windows_service(
    agent_id: str, body: WindowsServiceControlBody, settings: SettingsDep,
) -> WindowsServiceControlResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    if not (
        settings.personal_mode and settings.windows_scm_read_enabled
        and settings.windows_scm_control_enabled
    ):
        raise HTTPException(status_code=403, detail="Windows SCM control disabled")
    try:
        allowed = settings.windows_scm_control_services
    except ValueError as exc:
        raise HTTPException(status_code=403, detail="invalid SCM control policy") from exc
    if body.name.lower() not in allowed:
        raise HTTPException(status_code=403, detail="service is not allowlisted")
    if not (connection.platform or "").lower().startswith("windows"):
        raise HTTPException(status_code=409, detail="Windows SCM requires a Windows Agent")
    require_agent_capability(connection, "service.control_windows_scm")
    operation = f"service.windows_scm.{body.action}"
    target = windows_service_control_target(body.name, body.action, body.expected_state)
    try:
        grant = await approval_store().consume(
            approval_id=body.approval_id, secret=body.approval_secret,
            agent_id=agent_id, operation=operation, target=target,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    audit_required(
        "approval_consumed", approval_id=grant.approval_id,
        agent_id=agent_id, operation=operation, target=target,
    )
    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    try:
        request = WindowsServiceControlRequest(
            request_id=request_id, name=body.name, action=body.action,
            expected_state=body.expected_state, approved=True,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if (
            not isinstance(reply, WindowsServiceControlResult)
            or reply.request_id != request_id or reply.name != body.name
            or reply.action != body.action
        ):
            raise HTTPException(status_code=502, detail="unexpected SCM response; reconcile state")
        audit_required(
            "windows_service_control", agent_id=agent_id, operation=operation,
            target=target, outcome=reply.outcome, dispatched=reply.dispatched,
        )
        return reply
    except (TimeoutError, ConnectionError):
        audit_required(
            "windows_service_control", agent_id=agent_id, operation=operation,
            target=target, outcome="uncertain", dispatched=None,
        )
        return WindowsServiceControlResult(
            request_id=request_id, name=body.name, action=body.action,
            outcome="uncertain", error="SCM response unavailable; reconcile state before retry",
        )
    finally:
        connection.pending.pop(request_id, None)


@app.post(
    "/api/v1/agents/{agent_id}/services/action",
    dependencies=[Depends(require_control_token)],
)
async def mutate_agent_service(
    agent_id: str, body: ServiceActionBody, settings: SettingsDep
) -> ServiceActionResult:
    connection = connections.get(agent_id)
    if connection is None:
        raise HTTPException(status_code=404, detail="agent not connected")
    operation = service_approval_operation(body.action)
    try:
        grant = await approval_store().consume(
            approval_id=body.approval_id,
            secret=body.approval_secret,
            agent_id=agent_id,
            operation=operation,
            target=body.unit,
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    request_id = uuid.uuid4().hex
    future = pending_request(connection, request_id)
    audit_required(
        "approval_consumed",
        approval_id=grant.approval_id,
        agent_id=agent_id,
        operation=grant.operation,
        target=grant.target,
    )
    try:
        request = ServiceActionRequest(
            request_id=request_id,
            unit=body.unit,
            action=body.action,
        )
        await connection.websocket.send_text(request.model_dump_json())
        reply = await asyncio.wait_for(future, timeout=settings.request_timeout_s)
        if not isinstance(reply, ServiceActionResult):
            raise HTTPException(status_code=502, detail="unexpected agent response")
        audit(
            "service_action",
            agent_id=agent_id,
            unit=body.unit,
            action=body.action,
            returncode=reply.returncode,
            rejected=reply.rejected,
        )
        return reply
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="agent service action timed out") from exc
    except ConnectionError as exc:
        raise HTTPException(status_code=503, detail="agent disconnected") from exc
    finally:
        connection.pending.pop(request_id, None)


@app.websocket("/ws/agent/{agent_id}")
async def agent_socket(websocket: WebSocket, agent_id: str) -> None:
    settings = get_settings()
    auth_source = await agent_auth_source(
        agent_id,
        websocket.headers.get("authorization"),
        settings,
    )
    if auth_source is None:
        audit("agent_auth_failed", agent_id=agent_id)
        await websocket.close(code=4401)
        return

    await websocket.accept()
    connection = AgentConnection(websocket=websocket)
    registered = False

    try:
        try:
            payload = await asyncio.wait_for(
                websocket.receive_json(), timeout=settings.request_timeout_s
            )
        except TimeoutError:
            audit("agent_hello_timeout", agent_id=agent_id)
            await websocket.close(code=4408, reason="hello timeout")
            return
        except ValueError:
            audit("agent_hello_invalid", agent_id=agent_id)
            await websocket.close(code=4400, reason="invalid hello")
            return
        connection.last_seen = datetime.now(UTC)
        if not isinstance(payload, dict) or payload.get("type") != "hello":
            audit("agent_hello_required", agent_id=agent_id)
            await websocket.close(code=4400, reason="hello required")
            return
        try:
            hello = AgentHello.model_validate(payload)
        except ValueError:
            audit("agent_hello_invalid", agent_id=agent_id)
            await websocket.close(code=4400, reason="invalid hello")
            return
        if hello.agent_id != agent_id:
            await websocket.close(code=4403, reason="agent identity mismatch")
            return

        protocol_version = negotiate_protocol(hello.protocol_min, hello.protocol_max)
        if protocol_version is None:
            audit(
                "agent_protocol_rejected",
                agent_id=agent_id,
                agent_protocol_min=hello.protocol_min,
                agent_protocol_max=hello.protocol_max,
                gateway_protocol_min=PROTOCOL_MIN_SUPPORTED,
                gateway_protocol_max=PROTOCOL_MAX_SUPPORTED,
            )
            await websocket.close(code=4406, reason="incompatible protocol")
            return

        connection.hostname = hello.hostname
        connection.platform = hello.platform
        connection.version = hello.version
        connection.protocol_version = protocol_version
        connection.capabilities = sorted(set(hello.capabilities))

        old = connections.get(agent_id)
        connections[agent_id] = connection
        registered = True
        if old is not None and old is not connection:
            await old.websocket.close(code=4000, reason="replaced by newer agent connection")

        audit(
            "agent_connected",
            agent_id=agent_id,
            auth_source=auth_source,
            protocol_version=protocol_version,
        )
        audit(
            "agent_hello",
            agent_id=agent_id,
            hostname=hello.hostname,
            protocol_version=protocol_version,
            capability_count=len(connection.capabilities),
        )

        while True:
            try:
                payload = await websocket.receive_json()
            except ValueError:
                await websocket.close(code=4400, reason="invalid protocol message")
                return
            connection.last_seen = datetime.now(UTC)
            if not isinstance(payload, dict):
                await websocket.close(code=4400, reason="invalid protocol message")
                return
            message_type = payload.get("type")

            if message_type == "hello":
                await websocket.close(code=4400, reason="duplicate hello")
                return

            if message_type == "heartbeat":
                try:
                    heartbeat = Heartbeat.model_validate(payload)
                except ValueError:
                    await websocket.close(code=4400, reason="invalid heartbeat")
                    return
                if heartbeat.agent_id != agent_id:
                    await websocket.close(code=4403, reason="agent identity mismatch")
                    return
                continue

            if message_type == "command_result":
                reply: AgentReply = CommandResult.model_validate(payload)
            elif message_type == "command_discovery_result":
                reply = CommandDiscoveryResult.model_validate(payload)
            elif message_type == "command_session_snapshot":
                reply = CommandSessionSnapshot.model_validate(payload)
            elif message_type == "command_session_output":
                reply = CommandSessionOutput.model_validate(payload)
            elif message_type == "command_session_line_output":
                reply = CommandSessionLineOutput.model_validate(payload)
            elif message_type == "command_session_input_result":
                reply = CommandSessionInputResult.model_validate(payload)
            elif message_type == "command_session_stdin_close_result":
                reply = CommandSessionStdinCloseResult.model_validate(payload)
            elif message_type == "command_session_discard_result":
                reply = CommandSessionDiscardResult.model_validate(payload)
            elif message_type == "session_list_result":
                reply = SessionListResult.model_validate(payload)
            elif message_type == "session_signal_result":
                reply = SessionSignalResult.model_validate(payload)
            elif message_type == "pty_session_snapshot":
                reply = PtySessionSnapshot.model_validate(payload)
            elif message_type == "pty_session_output":
                reply = PtySessionOutput.model_validate(payload)
            elif message_type == "pty_session_line_output":
                reply = PtySessionLineOutput.model_validate(payload)
            elif message_type == "pty_session_input_result":
                reply = PtySessionInputResult.model_validate(payload)
            elif message_type == "pty_session_resize_result":
                reply = PtySessionResizeResult.model_validate(payload)
            elif message_type == "pty_session_discard_result":
                reply = PtySessionDiscardResult.model_validate(payload)
            elif message_type == "ping_result":
                reply = PingResult.model_validate(payload)
            elif message_type == "file_root_list_result":
                reply = FileRootListResult.model_validate(payload)
            elif message_type == "directory_list_result":
                reply = DirectoryListResult.model_validate(payload)
            elif message_type == "directory_tree_result":
                reply = DirectoryTreeResult.model_validate(payload)
            elif message_type == "file_info_result":
                reply = FileInfoResult.model_validate(payload)
            elif message_type == "file_read_result":
                reply = FileReadResult.model_validate(payload)
            elif message_type == "binary_read_result":
                reply = BinaryReadResult.model_validate(payload)
            elif message_type == "binary_write_result":
                reply = BinaryWriteResult.model_validate(payload)
            elif message_type == "file_replacement_commit_intent_result":
                reply = ReplacementCommitIntentResult.model_validate(payload)
            elif message_type == "directory_windows_intent_result":
                reply = WindowsDirectoryIntentResult.model_validate(payload)
            elif message_type == "file_windows_move_plan_result":
                reply = WindowsFileMovePlanResult.model_validate(payload)
            elif message_type == "directory_windows_plan_result":
                reply = WindowsDirectoryPlanResult.model_validate(payload)
            elif message_type == "file_replacement_status_result":
                reply = ReplacementStatusResult.model_validate(payload)
            elif message_type == "file_replacement_prepare_result":
                reply = ReplacementPrepareResult.model_validate(payload)
            elif message_type == "upload_start_result":
                reply = UploadStartResult.model_validate(payload)
            elif message_type == "upload_chunk_result":
                reply = UploadChunkResult.model_validate(payload)
            elif message_type == "upload_finish_result":
                reply = UploadFinishResult.model_validate(payload)
            elif message_type == "download_start_result":
                reply = DownloadStartResult.model_validate(payload)
            elif message_type == "download_chunk_result":
                reply = DownloadChunkResult.model_validate(payload)
            elif message_type == "transfer_status_result":
                reply = TransferStatusResult.model_validate(payload)
            elif message_type == "transfer_close_result":
                reply = TransferCloseResult.model_validate(payload)
            elif message_type == "document_preview_result":
                reply = DocumentPreviewResult.model_validate(payload)
            elif message_type == "document_edit_result":
                reply = DocumentEditResult.model_validate(payload)
            elif message_type == "archive_inspect_result":
                reply = ArchiveInspectResult.model_validate(payload)
            elif message_type == "archive_extract_result":
                reply = ArchiveExtractResult.model_validate(payload)
            elif message_type == "archive_create_result":
                reply = ArchiveCreateResult.model_validate(payload)
            elif message_type == "pdf_compose_result":
                reply = PdfComposeResult.model_validate(payload)
            elif message_type == "pdf_render_result":
                reply = PdfRenderResult.model_validate(payload)
            elif message_type == "pdf_rewrite_result":
                reply = PdfRewriteResult.model_validate(payload)
            elif message_type == "image_preview_result":
                reply = ImagePreviewResult.model_validate(payload)
            elif message_type == "file_line_read_result":
                reply = FileLineReadResult.model_validate(payload)
            elif message_type == "file_tail_result":
                reply = FileTailResult.model_validate(payload)
            elif message_type == "file_read_many_result":
                reply = FileReadManyResult.model_validate(payload)
            elif message_type == "file_write_result":
                reply = FileWriteResult.model_validate(payload)
            elif message_type == "file_append_result":
                reply = FileAppendResult.model_validate(payload)
            elif message_type == "file_edit_result":
                reply = FileEditResult.model_validate(payload)
            elif message_type == "file_search_result":
                reply = FileSearchResult.model_validate(payload)
            elif message_type == "file_search_session_page":
                reply = FileSearchSessionPage.model_validate(payload)
            elif message_type == "file_search_session_list_result":
                reply = FileSearchSessionListResult.model_validate(payload)
            elif message_type == "file_search_session_stop_result":
                reply = FileSearchSessionStopResult.model_validate(payload)
            elif message_type == "path_mutation_result":
                reply = PathMutationResult.model_validate(payload)
            elif message_type == "process_list_result":
                reply = ProcessListResult.model_validate(payload)
            elif message_type == "process_info_result":
                reply = ProcessInfoResult.model_validate(payload)
            elif message_type == "windows_service_control_result":
                reply = WindowsServiceControlResult.model_validate(payload)
            elif message_type == "launchd_control_result":
                reply = LaunchdControlResult.model_validate(payload)
            elif message_type == "launchd_config_result":
                reply = LaunchdConfigResult.model_validate(payload)
            elif message_type == "launchd_list_result":
                reply = LaunchdListResult.model_validate(payload)
            elif message_type == "launchd_status_result":
                reply = LaunchdStatusResult.model_validate(payload)
            elif message_type == "windows_service_config_result":
                reply = WindowsServiceConfigResult.model_validate(payload)
            elif message_type == "windows_service_list_result":
                reply = WindowsServiceListResult.model_validate(payload)
            elif message_type == "service_status_result":
                reply = ServiceStatusResult.model_validate(payload)
            elif message_type == "process_terminate_result":
                reply = ProcessTerminateResult.model_validate(payload)
            elif message_type == "process_signal_result":
                reply = ProcessSignalResult.model_validate(payload)
            elif message_type == "service_action_result":
                reply = ServiceActionResult.model_validate(payload)
            elif message_type == "profile_readiness_result":
                reply = ProfileReadinessResult.model_validate(payload)
            elif message_type == "accelerator_status_result":
                reply = AcceleratorStatusResult.model_validate(payload)
            elif message_type == "system_health_result":
                reply = SystemHealthResult.model_validate(payload)
            elif message_type == "port_lookup_result":
                reply = PortLookupResult.model_validate(payload)
            elif message_type == "service_logs_result":
                reply = ServiceLogsResult.model_validate(payload)
            elif message_type == "git_status_result":
                reply = GitStatusResult.model_validate(payload)
            elif message_type == "tree_inspect_result":
                reply = TreeInspectResult.model_validate(payload)
            elif message_type == "tree_mutation_result":
                reply = TreeMutationResult.model_validate(payload)
            else:
                continue

            future = connection.pending.get(reply.request_id)
            if future is not None and not future.done():
                future.set_result(reply)
    except WebSocketDisconnect:
        pass
    finally:
        if registered and connections.get(agent_id) is connection:
            connections.pop(agent_id, None)
        for future in connection.pending.values():
            if not future.done():
                future.set_exception(ConnectionError("agent disconnected"))
        if registered:
            audit("agent_disconnected", agent_id=agent_id)


def run() -> None:
    settings = get_settings()
    settings.validate_gateway_security()
    uvicorn.run(app, host=settings.bind_host, port=settings.bind_port)
