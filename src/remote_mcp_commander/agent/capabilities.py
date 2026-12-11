from __future__ import annotations

import os
import shutil
from pathlib import Path

from remote_mcp_commander.agent.development_inventory import discover_development_inventory
from remote_mcp_commander.agent.development_profile_protocol import readiness_enabled
from remote_mcp_commander.agent.diagnostics import TRUSTED_SYSTEM_PATH
from remote_mcp_commander.agent.git_ops import TRUSTED_GIT_PATH
from remote_mcp_commander.agent.native_commands import WINDOWS_STDIN_PROFILE
from remote_mcp_commander.agent.platform_adapter import native_adapter
from remote_mcp_commander.agent.pty_ops import resolve_pty_executable
from remote_mcp_commander.agent.windows_conpty_policy import available_conpty_profiles
from remote_mcp_commander.agent.windows_devtools import VERSION_PROFILES
from remote_mcp_commander.agent.windows_remote_prepare import configured_recovery_journal_path
from remote_mcp_commander.config import Settings
from remote_mcp_commander.policy import (
    generic_executables_for_mode,
    resolve_generic_executable,
)
from remote_mcp_commander.protocol import CommandDiscoveryResult, CommandProfileState

# Keep the Agent dispatch boundary independent of Gateway capability filtering.
_WINDOWS_FILE_REQUEST_PREFIXES = (
    "file_", "binary_", "directory_", "upload_", "download_", "transfer_",
    "document_", "docx_", "xlsx_", "pdf_", "image_", "path_", "archive_", "tree_",
    "git_status_",
)
_WINDOWS_VERIFIED_READ_REQUESTS = frozenset({
    "file_read_request", "file_line_read_request", "file_tail_request",
    "file_read_many_request", "file_root_list_request",
    "directory_list_request", "file_info_request", "directory_tree_request",
    "file_search_request", "file_search_session_start_request",
    "file_search_session_more_request", "file_search_session_list_request",
    "file_search_session_stop_request", "binary_read_request", "download_start_request",
    "download_chunk_request", "transfer_status_request", "transfer_close_request",
})


_WINDOWS_UPLOAD_REQUESTS = frozenset({
    "upload_start_request", "upload_chunk_request", "upload_finish_request",
})


def native_file_request_allowed(
    message_type: str, *, family: str, verified_read_enabled: bool,
    approved_upload_enabled: bool = False,
    replacement_prepare_enabled: bool = False,
    commit_intent_enabled: bool = False,
    directory_plan_enabled: bool = False,
    directory_intent_enabled: bool = False,
) -> bool:
    if message_type.startswith("file_windows_move_"):
        return (
            family == "windows" and verified_read_enabled and directory_plan_enabled
            and message_type == "file_windows_move_plan_request"
        )
    if message_type.startswith("directory_windows_"):
        return (
            family == "windows" and verified_read_enabled and directory_plan_enabled
            and (
                message_type == "directory_windows_plan_request"
                or (
                    directory_intent_enabled
                    and message_type == "directory_windows_intent_request"
                )
            )
        )
    if message_type.startswith("file_replacement_"):
        return (
            family == "windows" and verified_read_enabled and replacement_prepare_enabled
            and (
                message_type in {
                    "file_replacement_prepare_request", "file_replacement_status_request",
                }
                or (
                    commit_intent_enabled
                    and message_type == "file_replacement_commit_intent_request"
                )
            )
        )
    if family != "windows" or not message_type.startswith(_WINDOWS_FILE_REQUEST_PREFIXES):
        return True
    return verified_read_enabled and (
        message_type in _WINDOWS_VERIFIED_READ_REQUESTS
        or (approved_upload_enabled and message_type in _WINDOWS_UPLOAD_REQUESTS)
    )


BASE_CAPABILITIES = {
    "command.discovery",
    "device.ping",
    "diagnostics.system_health",
    "diagnostics.port_lookup",
    "process.list",
    "process.info",
    "process.terminate",
    "process.signal",
}
PDF_RENDER_PATH = Path("/usr/bin/soffice")
PDF_REWRITE_PATHS = (
    PDF_RENDER_PATH,
    Path("/usr/bin/pdfinfo"),
    Path("/usr/bin/pdfdetach"),
    Path("/usr/bin/pdfseparate"),
    Path("/usr/bin/pdfunite"),
)


def _pdf_render_available() -> bool:
    return PDF_RENDER_PATH.is_file() and os.access(PDF_RENDER_PATH, os.X_OK)


def _pdf_rewrite_available() -> bool:
    return all(path.is_file() and os.access(path, os.X_OK) for path in PDF_REWRITE_PATHS)


def _resolve_configured_command(name: str, settings: Settings) -> str | None:
    if name in VERSION_PROFILES:
        return resolve_generic_executable(
            name, search_path=settings.command_search_path,
            windows_tool_registry_json=settings.windows_tool_registry_json,
        )
    return resolve_generic_executable(name, search_path=settings.command_search_path)


def detect_capabilities(settings: Settings, roots: list[Path]) -> list[str]:
    capabilities = set(BASE_CAPABILITIES)
    if readiness_enabled(settings):
        capabilities.add("diagnostics.profile_readiness")
    if settings.personal_mode:
        if settings.ollama_status_enabled:
            capabilities.add("diagnostics.ollama_status")
        if settings.nvidia_status_enabled and "nvidia-smi" in settings.executable_allowlist:
            capabilities.add("diagnostics.nvidia_status")


    adapter = native_adapter()
    systemctl = (
        shutil.which("systemctl", path=TRUSTED_SYSTEM_PATH) if adapter.supports_systemd else None
    )
    if systemctl is not None:
        capabilities.update({"service.status", "service.action"})

    if (
        adapter.family == "windows" and settings.personal_mode
        and settings.windows_scm_read_enabled
    ):
        capabilities.update({
            "service.status", "service.status_windows_scm", "service.list_windows_scm",
        })
        if settings.windows_scm_config_enabled:
            capabilities.add("service.config_windows_scm")
        if settings.windows_scm_control_enabled:
            try:
                if settings.windows_scm_control_services:
                    capabilities.add("service.control_windows_scm")
            except ValueError:
                pass  # Fail closed on malformed local configuration.

    if (
        adapter.family == "macos" and settings.personal_mode
        and settings.macos_launchd_read_enabled and os.access("/bin/launchctl", os.X_OK)
    ):
        capabilities.add("service.status_macos_launchd")
        if settings.macos_launchd_control_enabled and getattr(os, "getuid", lambda: 0)() > 0:
            try:
                if settings.macos_launchd_control_services:
                    capabilities.add("service.control_macos_launchd")
            except ValueError:
                pass
        if settings.macos_launchd_config_enabled:
            capabilities.add("service.config_macos_launchd")
        if settings.macos_launchd_list_enabled:
            capabilities.add("service.list_macos_launchd")

    journalctl = (
        shutil.which("journalctl", path=TRUSTED_SYSTEM_PATH) if adapter.supports_systemd else None
    )
    if journalctl is not None:
        capabilities.add("service.logs")

    if roots and adapter.family == "windows" and settings.windows_verified_read_enabled:
        capabilities.update({
            "file.read", "file.read_lines", "file.tail", "file.read_many",
            "filesystem.discovery", "filesystem.tree_list",
            "filesystem.search", "filesystem.search_session",
            "file.binary_read", "file.transfer_download",
        })

    if (
        roots and adapter.family == "windows" and settings.windows_verified_read_enabled
        and settings.windows_approved_upload_enabled and settings.personal_mode
    ):
        capabilities.add("file.transfer_upload_approved_create")

    if (
        roots and adapter.family == "windows" and settings.windows_verified_read_enabled
        and settings.windows_replacement_prepare_enabled and settings.personal_mode
        and configured_recovery_journal_path(settings.windows_recovery_journal_path, roots)
        is not None
    ):
        capabilities.update({"file.replacement.prepare", "file.replacement.status"})
        if settings.windows_commit_intent_enabled:
            capabilities.add("file.replacement.commit_intent")

    if (
        roots and adapter.family == "windows" and settings.windows_verified_read_enabled
        and settings.windows_directory_plan_enabled and settings.personal_mode
    ):
        capabilities.update({"filesystem.windows_directory_plan", "file.windows_move_plan"})
        if (
            settings.windows_directory_intent_enabled
            and configured_recovery_journal_path(settings.windows_recovery_journal_path, roots)
            is not None
        ):
            capabilities.add("filesystem.windows_directory_intent")

    if roots and adapter.family != "windows":
        capabilities.update(
            {
                "filesystem.discovery",
                "filesystem.tree_list",
                "filesystem.search",
                "filesystem.search_session",
                "filesystem.tree",
                "file.read",
                "file.read_lines",
                "file.tail",
                "file.read_many",
                "file.binary_read",
                "file.binary_write",
                "file.transfer_upload",
                "file.transfer_download",
                "document.preview",
                "document.edit",
                "archive.inspect",
                "pdf.compose",
                "image.preview",
                "file.write",
                "file.append",
                "file.edit",
            }
        )
        if adapter.family != "windows":
            capabilities.add("command.cwd")
        if _pdf_render_available():
            capabilities.add("pdf.render")
        if _pdf_rewrite_available():
            capabilities.add("pdf.rewrite")
        if settings.operation_mode == "personal":
            capabilities.update({
                "filesystem.mutate",
                "filesystem.tree_mutate",
                "archive.extract",
                "archive.create",
            })
        if shutil.which("git", path=TRUSTED_GIT_PATH) is not None:
            capabilities.add("git.status")

    if settings.personal_mode and adapter.family != "windows":
        capabilities.add("command.env")

    configured = settings.executable_allowlist
    if not settings.personal_mode:
        configured = configured.intersection(generic_executables_for_mode(settings.operation_mode))
    if any(
        _resolve_configured_command(name, settings) is not None
        for name in configured
    ):
        capabilities.update(
            {
                "command.execute",
                "command.session",
                "command.timeout",
                "command.output_lines",
            }
        )

    if "command.session" in capabilities and (
        adapter.family != "windows"
        or (
            settings.personal_mode and WINDOWS_STDIN_PROFILE in configured
            and resolve_generic_executable(
                WINDOWS_STDIN_PROFILE, search_path=settings.command_search_path,
            ) is not None
        )
    ):
        capabilities.add("command.stdin")

    if adapter.supports_posix_pty and any(
        resolve_pty_executable(name, search_path=settings.command_search_path) is not None
        for name in settings.pty_executable_allowlist
    ):
        capabilities.update({"command.pty", "command.pty_output_lines"})
    elif adapter.family == "windows" and available_conpty_profiles(
        enabled=settings.windows_conpty_enabled, personal_mode=settings.personal_mode,
        allowlist=settings.explicit_pty_executable_allowlist,
    ):
        capabilities.update({
            "command.pty", "command.pty_output_lines", "command.pty_windows_fixed",
        })

    if {"command.output_lines", "command.pty_output_lines"}.intersection(capabilities):
        capabilities.update({"command.output_wait", "command.output_char_wait"})

    if {"command.session", "command.pty"}.intersection(capabilities):
        capabilities.add("command.session_list")

    if (
        settings.personal_mode
        and adapter.family != "windows"
        and not settings.personal_process_approval_required
        and {"command.session", "command.pty"}.intersection(capabilities)
    ):
        capabilities.add("command.session_signal")

    return sorted(capabilities)


def discover_commands(settings: Settings, request_id: str) -> CommandDiscoveryResult:
    generic_profiles = settings.executable_allowlist
    if not settings.personal_mode:
        generic_profiles = generic_profiles.intersection(
            generic_executables_for_mode(settings.operation_mode)
        )
    generic_profiles = sorted(generic_profiles)
    generic_available: list[str] = []
    generic_unavailable: list[str] = []
    for name in generic_profiles:
        target = _resolve_configured_command(name, settings)
        (generic_available if target is not None else generic_unavailable).append(name)

    adapter = native_adapter()
    pty_profiles = sorted(settings.pty_executable_allowlist)
    windows_profiles = available_conpty_profiles(
        enabled=settings.windows_conpty_enabled, personal_mode=settings.personal_mode,
        allowlist=settings.explicit_pty_executable_allowlist,
    ) if adapter.family == "windows" else set()
    pty_available: list[str] = []
    pty_unavailable: list[str] = []
    for name in pty_profiles:
        target = (
            resolve_pty_executable(name, search_path=settings.command_search_path)
            if adapter.supports_posix_pty
            else None
        )
        available = target is not None or name in windows_profiles
        (pty_available if available else pty_unavailable).append(name)

    # Fixed diagnostic names; do not probe unregistered executables.
    diagnostics: dict[str, CommandProfileState] = {}
    for name in ("conda", "python", "python3", "pytest", "ollama", "nvidia-smi"):
        if name in generic_available:
            diagnostics[name] = "available"
        elif name in generic_unavailable:
            diagnostics[name] = "configured_unresolved"
        elif not settings.personal_mode and name not in generic_executables_for_mode(
            settings.operation_mode
        ):
            diagnostics[name] = "not_permitted_by_mode"
        else:
            diagnostics[name] = "not_registered"

    return CommandDiscoveryResult(
        request_id=request_id,
        operation_mode=settings.operation_mode,
        generic_available=generic_available,
        generic_unavailable=generic_unavailable,
        generic_diagnostics=diagnostics,
        development_inventory=discover_development_inventory(settings),
        pty_available=pty_available,
        pty_unavailable=pty_unavailable,
    )
