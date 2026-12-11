from __future__ import annotations

import asyncio
import json
import platform
import socket
import sqlite3

import websockets

from remote_mcp_commander import __version__
from remote_mcp_commander.agent.accelerator_collectors import (
    collect_nvidia_status,
    collect_ollama_status,
)
from remote_mcp_commander.agent.archive_ops import create_archive, extract_archive, inspect_archive
from remote_mcp_commander.agent.binary_ops import read_binary_file, write_binary_file
from remote_mcp_commander.agent.capabilities import (
    detect_capabilities,
    discover_commands,
    native_file_request_allowed,
)
from remote_mcp_commander.agent.development_profile_protocol import handle_profile_readiness
from remote_mcp_commander.agent.diagnostics import lookup_port, service_logs, system_health
from remote_mcp_commander.agent.document_edit_ops import edit_xlsx_range, replace_docx_text
from remote_mcp_commander.agent.document_ops import preview_document
from remote_mcp_commander.agent.edit_ops import edit_text_file
from remote_mcp_commander.agent.file_ops import (
    allowed_roots,
    append_text_file,
    read_many_text_files,
    read_text_file,
    read_text_lines,
    tail_text_file,
    write_text_file,
)
from remote_mcp_commander.agent.filesystem_ops import (
    file_info,
    list_directory,
    list_directory_tree,
    list_file_roots,
)
from remote_mcp_commander.agent.git_ops import git_status
from remote_mcp_commander.agent.image_ops import preview_image
from remote_mcp_commander.agent.line_wait_dispatcher import LineOutputWaitDispatcher
from remote_mcp_commander.agent.one_shot import OneShotCommandDispatcher
from remote_mcp_commander.agent.path_ops import mutate_path
from remote_mcp_commander.agent.pdf_ops import compose_pdf_pages
from remote_mcp_commander.agent.pdf_render_ops import render_pdf_from_markdown
from remote_mcp_commander.agent.pdf_rewrite_ops import rewrite_pdf_with_markdown
from remote_mcp_commander.agent.pty_ops import PtySessionManager
from remote_mcp_commander.agent.search_ops import search_files
from remote_mcp_commander.agent.search_session_ops import (
    FileSearchSessionManager,
    FileSearchStartDispatcher,
)
from remote_mcp_commander.agent.session_ops import CommandSessionManager
from remote_mcp_commander.agent.system_ops import (
    launchd_service_config,
    launchd_service_control,
    launchd_service_status,
    list_launchd_services,
    list_processes,
    list_windows_services,
    process_info,
    service_action,
    service_status,
    signal_process,
    terminate_process,
    windows_service_config,
    windows_service_control,
)
from remote_mcp_commander.agent.transfer_ops import FileTransferManager
from remote_mcp_commander.agent.tree_ops import inspect_tree, mutate_tree
from remote_mcp_commander.agent.windows_commit_intent import CommitIntentStore
from remote_mcp_commander.agent.windows_conpty_sessions import WindowsPtySessionManager
from remote_mcp_commander.agent.windows_directory_intent import (
    DirectoryIntentStore,
    record_directory_intent,
)
from remote_mcp_commander.agent.windows_directory_remote import plan_windows_directory
from remote_mcp_commander.agent.windows_move_plan import plan_windows_file_move
from remote_mcp_commander.agent.windows_recovery_journal import RecoveryJournal
from remote_mcp_commander.agent.windows_remote_prepare import (
    configured_recovery_journal_path,
    inspect_approved_replacement,
    prepare_approved_replacement,
    record_remote_commit_intent,
)
from remote_mcp_commander.config import Settings, get_settings
from remote_mcp_commander.protocol import (
    PROTOCOL_MAX_SUPPORTED,
    PROTOCOL_MIN_SUPPORTED,
    AcceleratorStatusRequest,
    AcceleratorStatusResult,
    AgentHello,
    ArchiveCreateRequest,
    ArchiveExtractRequest,
    ArchiveInspectRequest,
    BinaryReadRequest,
    BinaryWriteRequest,
    CommandDiscoveryRequest,
    CommandDiscoveryResult,
    CommandRequest,
    CommandSessionCancelRequest,
    CommandSessionDiscardRequest,
    CommandSessionInputRequest,
    CommandSessionLineOutputRequest,
    CommandSessionOutputRequest,
    CommandSessionStartRequest,
    CommandSessionStatusRequest,
    CommandSessionStdinCloseRequest,
    DirectoryListRequest,
    DirectoryTreeRequest,
    DocumentPreviewRequest,
    DocxTextReplaceRequest,
    DownloadChunkRequest,
    DownloadStartRequest,
    FileAppendRequest,
    FileEditRequest,
    FileInfoRequest,
    FileLineReadRequest,
    FileReadManyRequest,
    FileReadRequest,
    FileRootListRequest,
    FileSearchRequest,
    FileSearchSessionListRequest,
    FileSearchSessionMoreRequest,
    FileSearchSessionStartRequest,
    FileSearchSessionStopRequest,
    FileTailRequest,
    FileWriteRequest,
    GitStatusRequest,
    Heartbeat,
    ImagePreviewRequest,
    LaunchdConfigRequest,
    LaunchdControlRequest,
    LaunchdListRequest,
    LaunchdStatusRequest,
    PathMutationRequest,
    PdfComposeRequest,
    PdfRenderRequest,
    PdfRewriteRequest,
    PingRequest,
    PingResult,
    PortLookupRequest,
    ProcessInfoRequest,
    ProcessListRequest,
    ProcessSignalRequest,
    ProcessTerminateRequest,
    ProfileReadinessRequest,
    ProfileReadinessResult,
    PtySessionCancelRequest,
    PtySessionDiscardRequest,
    PtySessionInputRequest,
    PtySessionLineOutputRequest,
    PtySessionOutputRequest,
    PtySessionResizeRequest,
    PtySessionStartRequest,
    PtySessionStatusRequest,
    ReplacementCommitIntentRequest,
    ReplacementPrepareRequest,
    ReplacementStatusRequest,
    ServiceActionRequest,
    ServiceLogsRequest,
    ServiceStatusRequest,
    SessionListRequest,
    SessionListResult,
    SessionSignalRequest,
    SessionSignalResult,
    SystemHealthRequest,
    TransferCloseRequest,
    TransferStatusRequest,
    TreeInspectRequest,
    TreeMutationRequest,
    UploadChunkRequest,
    UploadFinishRequest,
    UploadStartRequest,
    WindowsDirectoryIntentRequest,
    WindowsDirectoryPlanRequest,
    WindowsFileMovePlanRequest,
    WindowsServiceConfigRequest,
    WindowsServiceControlRequest,
    WindowsServiceListRequest,
    XlsxRangeEditRequest,
)


async def heartbeat_loop(websocket: websockets.ClientConnection, agent_id: str) -> None:
    while True:
        await asyncio.sleep(15)
        await websocket.send(Heartbeat(agent_id=agent_id).model_dump_json())


def agent_hello(settings: Settings, capabilities: list[str]) -> AgentHello:
    return AgentHello(
        agent_id=settings.agent_id,
        hostname=socket.gethostname(),
        platform=platform.platform(),
        version=__version__,
        protocol_min=PROTOCOL_MIN_SUPPORTED,
        protocol_max=PROTOCOL_MAX_SUPPORTED,
        capabilities=capabilities,
    )


async def handle_runtime_diagnostic(
    payload: dict, settings: Settings,
) -> AcceleratorStatusResult | CommandDiscoveryResult | ProfileReadinessResult | None:
    """Handle read-only runtime diagnostic messages."""
    if payload.get("type") == "profile_readiness_request":
        request = ProfileReadinessRequest.model_validate(payload)
        return await asyncio.to_thread(handle_profile_readiness, request, settings)
    if payload.get("type") == "accelerator_status_request":
        request = AcceleratorStatusRequest.model_validate(payload)
        result = AcceleratorStatusResult(request_id=request.request_id)
        if request.include_ollama:
            result.ollama = await collect_ollama_status(settings)
        if request.include_nvidia:
            result.nvidia = await collect_nvidia_status(settings)
        return result
    if payload.get("type") == "command_discovery_request":
        request = CommandDiscoveryRequest.model_validate(payload)
        return await asyncio.to_thread(discover_commands, settings, request.request_id)
    return None


async def agent_loop() -> None:
    settings = get_settings()
    token = settings.load_agent_token()
    settings.validate_agent_security(token)
    headers = {"Authorization": f"Bearer {token}"}
    roots = allowed_roots(settings.allowed_roots)
    recovery_journal = None
    commit_intent_store = None
    directory_intent_store = None
    if settings.personal_mode and settings.windows_verified_read_enabled and (
        settings.windows_replacement_prepare_enabled
    ):
        database = configured_recovery_journal_path(settings.windows_recovery_journal_path, roots)
        if database is not None:
            try:
                recovery_journal = RecoveryJournal(database)
            except (OSError, ValueError, sqlite3.Error):
                recovery_journal = None

    if recovery_journal is not None and settings.windows_commit_intent_enabled:
        try:
            commit_intent_store = CommitIntentStore(recovery_journal)
        except (OSError, ValueError, sqlite3.Error):
            commit_intent_store = None

    if (
        settings.personal_mode and settings.windows_verified_read_enabled
        and settings.windows_directory_plan_enabled and settings.windows_directory_intent_enabled
    ):
        database = configured_recovery_journal_path(settings.windows_recovery_journal_path, roots)
        if database is not None:
            try:
                directory_intent_store = DirectoryIntentStore(RecoveryJournal(database))
            except (OSError, ValueError, sqlite3.Error):
                directory_intent_store = None

    while True:
        try:
            async with websockets.connect(
                settings.gateway_ws,
                additional_headers=headers,
                ping_interval=20,
                ping_timeout=20,
                max_size=2_097_152,
            ) as websocket:
                sessions = CommandSessionManager(
                    allowlist=settings.executable_allowlist,
                    timeout_s=settings.session_timeout_s,
                    max_output_bytes=settings.max_output_bytes,
                    max_active=settings.session_max_active,
                    history_limit=settings.session_history_limit,
                    max_input_bytes=settings.session_input_max_bytes,
                    exec_search_path=settings.command_search_path,
                    policy_mode=settings.operation_mode,
                    child_env=settings.command_environment,
                    roots=roots,
                    windows_tool_registry_json=settings.windows_tool_registry_json,
                )
                pty_sessions: PtySessionManager | WindowsPtySessionManager
                if platform.system() == "Windows":
                    pty_sessions = WindowsPtySessionManager(settings)
                else:
                    pty_sessions = PtySessionManager(
                        allowlist=settings.pty_executable_allowlist,
                        timeout_s=settings.pty_timeout_s,
                        max_output_bytes=settings.max_output_bytes,
                        max_input_bytes=settings.pty_input_max_bytes,
                        max_active=settings.pty_max_active,
                        history_limit=settings.session_history_limit,
                        exec_search_path=settings.command_search_path,
                        child_env=settings.command_environment,
                        personal_mode=settings.personal_mode,
                        roots=roots,
                    )
                one_shot = OneShotCommandDispatcher(
                    allowlist=settings.executable_allowlist,
                    timeout_s=settings.exec_timeout_s,
                    max_output_bytes=settings.max_output_bytes,
                    max_active=settings.session_max_active,
                    exec_search_path=settings.command_search_path,
                    policy_mode=settings.operation_mode,
                    child_env=settings.command_environment,
                    roots=roots,
                    windows_tool_registry_json=settings.windows_tool_registry_json,
                )
                search_sessions = FileSearchSessionManager(
                    roots=roots, windows_read_enabled=settings.windows_verified_read_enabled,
                )
                search_starts = FileSearchStartDispatcher(search_sessions)
                line_waits = LineOutputWaitDispatcher(sessions, pty_sessions)
                transfers = FileTransferManager(
                    roots=roots,
                    max_bytes=settings.transfer_max_bytes,
                    ttl_s=settings.transfer_session_ttl_s,
                    max_active=settings.transfer_max_active,
                    windows_read_enabled=settings.windows_verified_read_enabled,
                    windows_upload_enabled=(
                        settings.windows_approved_upload_enabled and settings.personal_mode
                    ),
                )
                capabilities = detect_capabilities(settings, roots)
                if recovery_journal is None:
                    capabilities = [
                        cap for cap in capabilities if not cap.startswith("file.replacement.")
                    ]
                if commit_intent_store is None:
                    capabilities = [
                        cap for cap in capabilities if cap != "file.replacement.commit_intent"
                    ]
                if directory_intent_store is None:
                    capabilities = [
                        cap for cap in capabilities if cap != "filesystem.windows_directory_intent"
                    ]
                hello = agent_hello(settings, capabilities)
                await websocket.send(hello.model_dump_json())
                heartbeat_task = asyncio.create_task(heartbeat_loop(websocket, settings.agent_id))
                transfer_reaper_task = asyncio.create_task(transfers.reaper_loop())
                try:
                    async for raw in websocket:
                        payload = json.loads(raw)
                        message_type = payload.get("type")
                        if isinstance(message_type, str) and not native_file_request_allowed(
                            message_type,
                            family=platform.system().lower(),
                            verified_read_enabled=settings.windows_verified_read_enabled,
                            replacement_prepare_enabled=(recovery_journal is not None),
                            commit_intent_enabled=(commit_intent_store is not None),
                            directory_intent_enabled=(directory_intent_store is not None),
                            directory_plan_enabled=(
                                settings.windows_directory_plan_enabled and settings.personal_mode
                            ),
                            approved_upload_enabled=(
                                settings.windows_approved_upload_enabled and settings.personal_mode
                            ),
                        ):
                            await websocket.close(code=1008, reason="unverified filesystem request")
                            break
                        if message_type == "ping_request":
                            ping = PingRequest.model_validate(payload)
                            await websocket.send(
                                PingResult(request_id=ping.request_id).model_dump_json()
                            )
                            continue

                        if message_type in {
                            "accelerator_status_request", "command_discovery_request",
                            "profile_readiness_request",
                        }:
                            diagnostic = await handle_runtime_diagnostic(payload, settings)
                            if diagnostic is not None:
                                await websocket.send(diagnostic.model_dump_json())
                            continue

                        if message_type == "system_health_request":
                            request = SystemHealthRequest.model_validate(payload)
                            result = await system_health(request.request_id)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "port_lookup_request":
                            request = PortLookupRequest.model_validate(payload)
                            result = await lookup_port(request.request_id, request.port)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "service_logs_request":
                            request = ServiceLogsRequest.model_validate(payload)
                            result = await service_logs(
                                request.request_id,
                                request.unit,
                                request.lines,
                                timeout_s=settings.exec_timeout_s,
                                max_output_bytes=settings.max_output_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "git_status_request":
                            request = GitStatusRequest.model_validate(payload)
                            result = await git_status(
                                request.request_id,
                                request.path,
                                roots=roots,
                                timeout_s=settings.exec_timeout_s,
                                max_output_bytes=settings.max_output_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "session_list_request":
                            request = SessionListRequest.model_validate(payload)
                            infos = []
                            if request.kind in {"all", "command"}:
                                infos.extend(
                                    await sessions.list_infos(
                                        include_completed=request.include_completed
                                    )
                                )
                            if request.kind in {"all", "pty"}:
                                infos.extend(
                                    await pty_sessions.list_infos(
                                        include_completed=request.include_completed
                                    )
                                )
                            infos.sort(
                                key=lambda info: (
                                    info.started_at.timestamp() if info.started_at else 0.0
                                ),
                                reverse=True,
                            )
                            total_count = len(infos)
                            result = SessionListResult(
                                request_id=request.request_id,
                                sessions=infos[: request.limit],
                                total_count=total_count,
                                truncated=total_count > request.limit,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "session_signal_request":
                            request = SessionSignalRequest.model_validate(payload)
                            if (
                                not settings.personal_mode
                                or settings.personal_process_approval_required
                            ):
                                result = SessionSignalResult(
                                    request_id=request.request_id,
                                    session_id=request.session_id,
                                    kind=request.kind,
                                    signal=request.signal,
                                    rejected=True,
                                    error="session signal is disabled by Agent policy",
                                )
                            elif request.kind == "command":
                                result = await sessions.signal_session(
                                    request.request_id, request.session_id, request.signal
                                )
                            else:
                                result = await pty_sessions.signal_session(
                                    request.request_id, request.session_id, request.signal
                                )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_start_request":
                            request = CommandSessionStartRequest.model_validate(payload)
                            result = await sessions.start(
                                request.request_id,
                                request.session_id,
                                request.argv,
                                cwd=request.cwd,
                                env_overrides=request.env,
                                timeout_s=request.timeout_s,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_status_request":
                            request = CommandSessionStatusRequest.model_validate(payload)
                            result = await sessions.status(request.request_id, request.session_id)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_cancel_request":
                            request = CommandSessionCancelRequest.model_validate(payload)
                            result = await sessions.cancel(request.request_id, request.session_id)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_input_request":
                            request = CommandSessionInputRequest.model_validate(payload)
                            result = await sessions.write_input(
                                request.request_id, request.session_id, request.data
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_stdin_close_request":
                            request = CommandSessionStdinCloseRequest.model_validate(payload)
                            result = await sessions.close_stdin(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_output_request":
                            request = CommandSessionOutputRequest.model_validate(payload)
                            if request.wait_ms:
                                await line_waits.submit_chars(request, websocket.send)
                                continue
                            result = await sessions.output(
                                request.request_id,
                                request.session_id,
                                stdout_offset=request.stdout_offset,
                                stderr_offset=request.stderr_offset,
                                max_chars=request.max_chars,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_line_output_request":
                            request = CommandSessionLineOutputRequest.model_validate(payload)
                            if request.wait_ms > 0:
                                await line_waits.submit_command(request, websocket.send)
                            else:
                                result = await sessions.output_lines(
                                    request.request_id,
                                    request.session_id,
                                    stream=request.stream,
                                    offset=request.offset,
                                    max_lines=request.max_lines,
                                    wait_ms=0,
                                )
                                await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "command_session_discard_request":
                            request = CommandSessionDiscardRequest.model_validate(payload)
                            result = await sessions.discard(request.request_id, request.session_id)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_start_request":
                            request = PtySessionStartRequest.model_validate(payload)
                            if isinstance(pty_sessions, WindowsPtySessionManager):
                                result = await pty_sessions.start(
                                    request.request_id, request.session_id, request.argv,
                                    approved_start=request.approved_start, cwd=request.cwd,
                                    env_overrides=request.env, columns=request.columns,
                                    rows=request.rows,
                                )
                            else:
                                result = await pty_sessions.start(
                                    request.request_id, request.session_id, request.argv,
                                    cwd=request.cwd, env_overrides=request.env,
                                    columns=request.columns, rows=request.rows,
                                )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_status_request":
                            request = PtySessionStatusRequest.model_validate(payload)
                            result = await pty_sessions.status(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_input_request":
                            request = PtySessionInputRequest.model_validate(payload)
                            result = await pty_sessions.input(
                                request.request_id, request.session_id, request.data
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_resize_request":
                            request = PtySessionResizeRequest.model_validate(payload)
                            result = await pty_sessions.resize(
                                request.request_id,
                                request.session_id,
                                columns=request.columns,
                                rows=request.rows,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_cancel_request":
                            request = PtySessionCancelRequest.model_validate(payload)
                            result = await pty_sessions.cancel(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_output_request":
                            request = PtySessionOutputRequest.model_validate(payload)
                            if request.wait_ms:
                                await line_waits.submit_chars(request, websocket.send)
                                continue
                            result = await pty_sessions.output(
                                request.request_id,
                                request.session_id,
                                offset=request.offset,
                                max_chars=request.max_chars,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_line_output_request":
                            request = PtySessionLineOutputRequest.model_validate(payload)
                            if request.wait_ms > 0:
                                await line_waits.submit_pty(request, websocket.send)
                            else:
                                result = await pty_sessions.output_lines(
                                    request.request_id, request.session_id,
                                    offset=request.offset, max_lines=request.max_lines,
                                    wait_ms=0,
                                )
                                await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pty_session_discard_request":
                            request = PtySessionDiscardRequest.model_validate(payload)
                            result = await pty_sessions.discard(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_root_list_request":
                            request = FileRootListRequest.model_validate(payload)
                            result = await list_file_roots(request.request_id, roots)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "directory_list_request":
                            request = DirectoryListRequest.model_validate(payload)
                            result = await list_directory(
                                request.request_id,
                                request.path,
                                roots=roots,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                                limit=request.limit,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "directory_tree_request":
                            request = DirectoryTreeRequest.model_validate(payload)
                            result = await list_directory_tree(
                                request.request_id,
                                request.path,
                                roots=roots,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                                depth=request.depth,
                                include_hidden=request.include_hidden,
                                per_directory_limit=request.per_directory_limit,
                                max_entries=request.max_entries,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_info_request":
                            request = FileInfoRequest.model_validate(payload)
                            result = await file_info(
                                request.request_id,
                                request.path,
                                roots=roots,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_read_request":
                            request = FileReadRequest.model_validate(payload)
                            result = await read_text_file(
                                request.request_id,
                                request.path,
                                roots=roots,
                                offset=request.offset,
                                max_bytes=request.max_bytes,
                                max_file_bytes=settings.file_max_bytes,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "binary_read_request":
                            request = BinaryReadRequest.model_validate(payload)
                            result = await read_binary_file(
                                request.request_id,
                                request.path,
                                roots=roots,
                                offset=request.offset,
                                max_bytes=request.max_bytes,
                                max_file_bytes=settings.file_max_bytes,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "binary_write_request":
                            request = BinaryWriteRequest.model_validate(payload)
                            result = await write_binary_file(
                                request.request_id,
                                request.path,
                                request.data_base64,
                                roots=roots,
                                overwrite=request.overwrite,
                                expected_sha256=request.expected_sha256,
                                max_file_bytes=settings.file_max_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_replacement_commit_intent_request":
                            request = ReplacementCommitIntentRequest.model_validate(payload)
                            result = await asyncio.to_thread(
                                record_remote_commit_intent, request, roots=roots,
                                store=commit_intent_store, enabled=commit_intent_store is not None,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "directory_windows_intent_request":
                            request = WindowsDirectoryIntentRequest.model_validate(payload)
                            result = await asyncio.to_thread(
                                record_directory_intent, request, roots=roots,
                                store=directory_intent_store,
                                enabled=directory_intent_store is not None,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_windows_move_plan_request":
                            request = WindowsFileMovePlanRequest.model_validate(payload)
                            result = await asyncio.to_thread(
                                plan_windows_file_move, request, roots=roots,
                                enabled=(
                                    settings.windows_verified_read_enabled
                                    and settings.windows_directory_plan_enabled
                                    and settings.personal_mode
                                ),
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "directory_windows_plan_request":
                            request = WindowsDirectoryPlanRequest.model_validate(payload)
                            result = await asyncio.to_thread(
                                plan_windows_directory, request, roots=roots,
                                enabled=(
                                    settings.windows_verified_read_enabled
                                    and settings.windows_directory_plan_enabled
                                    and settings.personal_mode
                                ),
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_replacement_status_request":
                            request = ReplacementStatusRequest.model_validate(payload)
                            result = await asyncio.to_thread(
                                inspect_approved_replacement, request, roots=roots,
                                journal=recovery_journal, enabled=recovery_journal is not None,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_replacement_prepare_request":
                            request = ReplacementPrepareRequest.model_validate(payload)
                            result = await asyncio.to_thread(
                                prepare_approved_replacement, request, roots=roots,
                                journal=recovery_journal, enabled=recovery_journal is not None,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "upload_start_request":
                            request = UploadStartRequest.model_validate(payload)
                            result = await transfers.start_upload(
                                request.request_id,
                                request.session_id,
                                request.path,
                                size=request.size,
                                sha256=request.sha256,
                                overwrite=request.overwrite,
                                expected_sha256=request.expected_sha256,
                                approved_create=request.approved_create,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "upload_chunk_request":
                            request = UploadChunkRequest.model_validate(payload)
                            result = await transfers.upload_chunk(
                                request.request_id,
                                request.session_id,
                                offset=request.offset,
                                data_base64=request.data_base64,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "upload_finish_request":
                            request = UploadFinishRequest.model_validate(payload)
                            result = await transfers.finish_upload(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "download_start_request":
                            request = DownloadStartRequest.model_validate(payload)
                            result = await transfers.start_download(
                                request.request_id, request.session_id, request.path
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "download_chunk_request":
                            request = DownloadChunkRequest.model_validate(payload)
                            result = await transfers.download_chunk(
                                request.request_id,
                                request.session_id,
                                offset=request.offset,
                                max_bytes=request.max_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "transfer_status_request":
                            request = TransferStatusRequest.model_validate(payload)
                            result = await transfers.status(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "transfer_close_request":
                            request = TransferCloseRequest.model_validate(payload)
                            result = await transfers.close(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "document_preview_request":
                            request = DocumentPreviewRequest.model_validate(payload)
                            result = await preview_document(
                                request.request_id,
                                request.path,
                                roots=roots,
                                page=request.page,
                                max_pages=request.max_pages,
                                sheet=request.sheet,
                                cell_range=request.cell_range,
                                max_rows=request.max_rows,
                                max_chars=request.max_chars,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "docx_text_replace_request":
                            request = DocxTextReplaceRequest.model_validate(payload)
                            result = await replace_docx_text(
                                request.request_id,
                                request.path,
                                request.old_text,
                                request.new_text,
                                roots=roots,
                                expected_sha256=request.expected_sha256,
                                expected_replacements=request.expected_replacements,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "xlsx_range_edit_request":
                            request = XlsxRangeEditRequest.model_validate(payload)
                            result = await edit_xlsx_range(
                                request.request_id,
                                request.path,
                                request.sheet,
                                request.cell_range,
                                request.values,
                                roots=roots,
                                expected_sha256=request.expected_sha256,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pdf_compose_request":
                            request = PdfComposeRequest.model_validate(payload)
                            result = await compose_pdf_pages(
                                request.request_id,
                                request.output_path,
                                request.sources,
                                roots=roots,
                                overwrite=request.overwrite,
                                expected_sha256=request.expected_sha256,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pdf_render_request":
                            request = PdfRenderRequest.model_validate(payload)
                            result = await render_pdf_from_markdown(
                                request.request_id,
                                request.output_path,
                                request.markdown,
                                roots=roots,
                                overwrite=request.overwrite,
                                expected_sha256=request.expected_sha256,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "pdf_rewrite_request":
                            request = PdfRewriteRequest.model_validate(payload)
                            result = await rewrite_pdf_with_markdown(
                                request.request_id,
                                request.source_path,
                                request.output_path,
                                request.segments,
                                roots=roots,
                                expected_source_sha256=request.expected_source_sha256,
                                overwrite=request.overwrite,
                                expected_output_sha256=request.expected_output_sha256,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "image_preview_request":
                            request = ImagePreviewRequest.model_validate(payload)
                            result = await preview_image(
                                request.request_id,
                                request.path,
                                roots=roots,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_line_read_request":
                            request = FileLineReadRequest.model_validate(payload)
                            result = await read_text_lines(
                                request.request_id, request.path, roots=roots,
                                offset=request.offset, max_lines=request.max_lines,
                                max_file_bytes=settings.file_max_bytes,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_tail_request":
                            request = FileTailRequest.model_validate(payload)
                            result = await tail_text_file(
                                request.request_id, request.path, roots=roots,
                                lines=request.lines, max_bytes=request.max_bytes,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_read_many_request":
                            request = FileReadManyRequest.model_validate(payload)
                            result = await read_many_text_files(
                                request.request_id,
                                request.paths,
                                roots=roots,
                                max_bytes_per_file=request.max_bytes_per_file,
                                max_total_bytes=request.max_total_bytes,
                                max_file_bytes=settings.file_max_bytes,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_write_request":
                            request = FileWriteRequest.model_validate(payload)
                            result = await write_text_file(
                                request.request_id,
                                request.path,
                                request.content,
                                roots=roots,
                                overwrite=request.overwrite,
                                expected_sha256=request.expected_sha256,
                                max_file_bytes=settings.file_max_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_append_request":
                            request = FileAppendRequest.model_validate(payload)
                            result = await append_text_file(
                                request.request_id, request.path, request.content, roots=roots,
                                expected_sha256=request.expected_sha256,
                                max_file_bytes=settings.file_max_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_edit_request":
                            request = FileEditRequest.model_validate(payload)
                            result = await edit_text_file(
                                request.request_id,
                                request.path,
                                request.old_text,
                                request.new_text,
                                roots=roots,
                                replace_all=request.replace_all,
                                max_file_bytes=settings.file_max_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_search_request":
                            request = FileSearchRequest.model_validate(payload)
                            result = await search_files(
                                request.request_id,
                                request.root,
                                request.query,
                                roots=roots,
                                windows_read_enabled=settings.windows_verified_read_enabled,
                                mode=request.mode,
                                file_glob=request.file_glob,
                                case_sensitive=request.case_sensitive,
                                max_results=request.max_results,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_search_session_start_request":
                            request = FileSearchSessionStartRequest.model_validate(payload)
                            await search_starts.submit(request, websocket.send)
                            continue

                        if message_type == "file_search_session_more_request":
                            request = FileSearchSessionMoreRequest.model_validate(payload)
                            result = await search_sessions.more(
                                request.request_id,
                                request.session_id,
                                request.limit,
                                offset=request.offset,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_search_session_list_request":
                            request = FileSearchSessionListRequest.model_validate(payload)
                            result = await search_sessions.list_sessions(request.request_id)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "file_search_session_stop_request":
                            request = FileSearchSessionStopRequest.model_validate(payload)
                            result = await search_sessions.stop(
                                request.request_id, request.session_id
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "path_mutation_request":
                            request = PathMutationRequest.model_validate(payload)
                            result = await mutate_path(
                                request.request_id,
                                request.operation,
                                request.path,
                                roots=roots,
                                destination=request.destination,
                                parents=request.parents,
                                overwrite=request.overwrite,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "archive_inspect_request":
                            request = ArchiveInspectRequest.model_validate(payload)
                            result = await inspect_archive(
                                request.request_id, request.path, roots=roots
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "archive_extract_request":
                            request = ArchiveExtractRequest.model_validate(payload)
                            result = await extract_archive(
                                request.request_id,
                                request.path,
                                request.destination,
                                roots=roots,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "archive_create_request":
                            request = ArchiveCreateRequest.model_validate(payload)
                            result = await create_archive(
                                request.request_id,
                                request.source_path,
                                request.output_path,
                                roots=roots,
                                expected_tree_sha256=request.expected_tree_sha256,
                                overwrite=request.overwrite,
                                expected_sha256=request.expected_sha256,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "tree_inspect_request":
                            request = TreeInspectRequest.model_validate(payload)
                            result = await inspect_tree(
                                request.request_id,
                                request.path,
                                roots=roots,
                                max_entries=request.max_entries,
                                max_total_bytes=request.max_total_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "tree_mutation_request":
                            request = TreeMutationRequest.model_validate(payload)
                            result = await mutate_tree(
                                request.request_id,
                                request.operation,
                                request.path,
                                roots=roots,
                                destination=request.destination,
                                expected_tree_sha256=request.expected_tree_sha256,
                                max_entries=request.max_entries,
                                max_total_bytes=request.max_total_bytes,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "process_list_request":
                            request = ProcessListRequest.model_validate(payload)
                            result = await list_processes(request.request_id, request.limit)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "process_info_request":
                            request = ProcessInfoRequest.model_validate(payload)
                            result = await process_info(request.request_id, request.pid)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "windows_service_control_request":
                            request = WindowsServiceControlRequest.model_validate(payload)
                            result = await windows_service_control(
                                request, settings,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "launchd_control_request":
                            request = LaunchdControlRequest.model_validate(payload)
                            result = await launchd_service_control(request, settings)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "launchd_config_request":
                            request = LaunchdConfigRequest.model_validate(payload)
                            result = await launchd_service_config(request, settings)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "launchd_list_request":
                            request = LaunchdListRequest.model_validate(payload)
                            result = await list_launchd_services(request, settings)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "launchd_status_request":
                            request = LaunchdStatusRequest.model_validate(payload)
                            result = await launchd_service_status(request, settings)
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "windows_service_config_request":
                            request = WindowsServiceConfigRequest.model_validate(payload)
                            result = await windows_service_config(
                                request.request_id, request.name, settings.exec_timeout_s,
                                enabled=(
                                    settings.personal_mode and settings.windows_scm_read_enabled
                                    and settings.windows_scm_config_enabled
                                ),
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "windows_service_list_request":
                            request = WindowsServiceListRequest.model_validate(payload)
                            result = await list_windows_services(
                                request.request_id, request.limit, settings.exec_timeout_s,
                                windows_scm_enabled=(
                                    settings.personal_mode and settings.windows_scm_read_enabled
                                ),
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "service_status_request":
                            request = ServiceStatusRequest.model_validate(payload)
                            result = await service_status(
                                request.request_id, request.unit, settings.exec_timeout_s,
                                windows_scm_enabled=(
                                    settings.personal_mode and settings.windows_scm_read_enabled
                                ),
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "process_terminate_request":
                            request = ProcessTerminateRequest.model_validate(payload)
                            result = await terminate_process(
                                request.request_id,
                                request.pid,
                                request.expected_create_time_ms,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "process_signal_request":
                            request = ProcessSignalRequest.model_validate(payload)
                            result = await signal_process(
                                request.request_id,
                                request.pid,
                                request.expected_create_time_ms,
                                request.signal,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type == "service_action_request":
                            request = ServiceActionRequest.model_validate(payload)
                            result = await service_action(
                                request.request_id,
                                request.unit,
                                request.action,
                                settings.exec_timeout_s,
                            )
                            await websocket.send(result.model_dump_json())
                            continue

                        if message_type != "command_request":
                            continue
                        request = CommandRequest.model_validate(payload)
                        await one_shot.submit(request, websocket.send)
                finally:
                    heartbeat_task.cancel()
                    transfer_reaper_task.cancel()
                    await asyncio.gather(
                        sessions.cancel_all(),
                        pty_sessions.cancel_all(),
                        one_shot.cancel_all(),
                        search_starts.cancel_all(),
                        line_waits.cancel_all(),
                        transfers.close_all(),
                    )
                    await asyncio.gather(
                        heartbeat_task, transfer_reaper_task, return_exceptions=True
                    )
        except (OSError, websockets.ConnectionClosed):
            await asyncio.sleep(2)


def run() -> None:
    asyncio.run(agent_loop())


if __name__ == "__main__":
    run()
