from __future__ import annotations

import asyncio
import os
import re
import shutil
import signal as signal_module
import time
from threading import Lock

import psutil

from remote_mcp_commander.agent.macos_launchd import LaunchdQueryError
from remote_mcp_commander.agent.macos_launchd import (
    enumerate_services as enumerate_launchd_services,
)
from remote_mcp_commander.agent.macos_launchd import query_service as query_launchd_service
from remote_mcp_commander.agent.macos_launchd import (
    query_service_configuration as query_launchd_configuration,
)
from remote_mcp_commander.agent.macos_launchd_control import (
    ControlRejected as LaunchdControlRejected,
)
from remote_mcp_commander.agent.macos_launchd_control import control_service as control_launchd
from remote_mcp_commander.agent.platform_adapter import native_adapter
from remote_mcp_commander.agent.windows_scm import (
    enumerate_services,
    query_service,
    query_service_configuration,
)
from remote_mcp_commander.agent.windows_scm_control import ControlRejected, control_service
from remote_mcp_commander.config import Settings
from remote_mcp_commander.protocol import (
    LaunchdConfigRequest,
    LaunchdConfigResult,
    LaunchdControlRequest,
    LaunchdControlResult,
    LaunchdListRequest,
    LaunchdListResult,
    LaunchdServiceInfo,
    LaunchdStatusRequest,
    LaunchdStatusResult,
    ProcessInfo,
    ProcessInfoResult,
    ProcessListResult,
    ProcessSignal,
    ProcessSignalResult,
    ProcessTerminateResult,
    ServiceAction,
    ServiceActionResult,
    ServiceStatusResult,
    WindowsServiceConfigResult,
    WindowsServiceConfiguration,
    WindowsServiceControlRequest,
    WindowsServiceControlResult,
    WindowsServiceInfo,
    WindowsServiceListResult,
)

SERVICE_UNIT_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,256}$")


def process_create_time_ms(pid: int) -> int | None:
    try:
        return round(psutil.Process(pid).create_time() * 1000)
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
        return None


def process_signal_value(requested_signal: ProcessSignal) -> int | None:
    return {
        "term": signal_module.SIGTERM,
        "kill": getattr(signal_module, "SIGKILL", None),
        "int": signal_module.SIGINT,
        "hup": getattr(signal_module, "SIGHUP", None),
    }[requested_signal]


def _optional_process_value(getter):
    try:
        return getter()
    except (psutil.AccessDenied, psutil.ZombieProcess, NotImplementedError):
        return None


def _process_snapshot(pid: int) -> ProcessInfo:
    """Read one identity-bound snapshot without sampling delays or sensitive fields."""
    process = psutil.Process(pid)
    created = process.create_time()
    with process.oneshot():
        name = process.name()
        username = _optional_process_value(process.username)
        status = _optional_process_value(process.status)
        memory = _optional_process_value(process.memory_info)
        cpu = _optional_process_value(process.cpu_times)
        parent = _optional_process_value(process.ppid)
        threads = _optional_process_value(process.num_threads)
    # A fresh object avoids cached creation times if the PID was reused.
    if psutil.Process(pid).create_time() != created:
        raise psutil.NoSuchProcess(pid)
    return ProcessInfo(
        pid=pid, create_time_ms=round(created * 1000), name=name,
        username=username, status=status,
        memory_rss=memory.rss if memory is not None else None,
        memory_vms=memory.vms if memory is not None else None,
        parent_pid=parent, thread_count=threads,
        cpu_user_seconds=cpu.user if cpu is not None else None,
        cpu_system_seconds=cpu.system if cpu is not None else None,
        elapsed_seconds=max(0.0, time.time() - created),
    )


def _list_processes_sync(request_id: str, limit: int) -> ProcessListResult:
    processes: list[ProcessInfo] = []
    for pid in sorted(psutil.pids()):
        if pid <= 0:
            continue
        try:
            processes.append(_process_snapshot(pid))
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        if len(processes) > limit:
            break
    return ProcessListResult(
        request_id=request_id, processes=processes[:limit],
        truncated=len(processes) > limit,
    )


async def list_processes(request_id: str, limit: int) -> ProcessListResult:
    return await asyncio.to_thread(_list_processes_sync, request_id, limit)


def _process_info_sync(request_id: str, pid: int) -> ProcessInfoResult:
    try:
        return ProcessInfoResult(request_id=request_id, process=_process_snapshot(pid))
    except psutil.NoSuchProcess:
        return ProcessInfoResult(
            request_id=request_id, rejected=True, error="process no longer exists"
        )
    except (psutil.AccessDenied, psutil.ZombieProcess):
        return ProcessInfoResult(
            request_id=request_id, rejected=True, error="process identity is not readable"
        )


async def process_info(request_id: str, pid: int) -> ProcessInfoResult:
    return await asyncio.to_thread(_process_info_sync, request_id, pid)


_LAUNCHD_QUERY_LOCK = Lock()


def _launchd_once(operation, *args, deadline, **kwargs):
    if not _LAUNCHD_QUERY_LOCK.acquire(blocking=False):
        raise RuntimeError("launchd query busy")
    try:
        remaining = deadline - time.monotonic()
        if remaining < 0.1:
            raise TimeoutError
        return operation(*args, timeout=min(remaining, 15.0), **kwargs)
    finally:
        _LAUNCHD_QUERY_LOCK.release()


async def launchd_service_status(
    request: LaunchdStatusRequest, settings: Settings,
) -> LaunchdStatusResult:
    identity = dict(
        request_id=request.request_id, label=request.label, domain=request.domain,
    )
    if not (
        native_adapter().family == "macos" and settings.personal_mode
        and settings.macos_launchd_read_enabled
    ):
        return LaunchdStatusResult(**identity, rejected=True, error="disabled")
    timeout = min(settings.exec_timeout_s, 15.0)
    try:
        item = await asyncio.wait_for(
            asyncio.to_thread(
                _launchd_once, query_launchd_service, request.label, request.domain,
                deadline=time.monotonic() + timeout,
            ), timeout=timeout,
        )
        return LaunchdStatusResult(**identity, state=item.state, pid=item.pid)
    except TimeoutError:
        error = "timed_out"
    except (LaunchdQueryError, OSError, ValueError):
        error = "unavailable"
    except RuntimeError:
        error = "busy"
    return LaunchdStatusResult(**identity, rejected=True, error=error)


async def list_launchd_services(
    request: LaunchdListRequest, settings: Settings,
) -> LaunchdListResult:
    identity = dict(request_id=request.request_id, domain=request.domain)
    if not (
        native_adapter().family == "macos" and settings.personal_mode
        and settings.macos_launchd_read_enabled and settings.macos_launchd_list_enabled
    ):
        return LaunchdListResult(**identity, rejected=True, error="disabled")
    timeout = min(settings.exec_timeout_s, 15.0)
    try:
        page = await asyncio.wait_for(
            asyncio.to_thread(
                _launchd_once, enumerate_launchd_services, request.domain,
                limit=request.limit, deadline=time.monotonic() + timeout,
            ), timeout=timeout,
        )
        if len(page.services) > request.limit:
            raise ValueError("launchd result exceeds requested limit")
        return LaunchdListResult(
            **identity, truncated=page.truncated, unparsed=page.unparsed,
            services=[
                LaunchdServiceInfo(label=item.label, pid=item.pid) for item in page.services
            ],
        )
    except TimeoutError:
        error = "timed_out"
    except (LaunchdQueryError, OSError, ValueError):
        error = "unavailable"
    except RuntimeError:
        error = "busy"
    return LaunchdListResult(**identity, rejected=True, error=error)


async def launchd_service_config(
    request: LaunchdConfigRequest, settings: Settings,
) -> LaunchdConfigResult:
    identity = dict(
        request_id=request.request_id, label=request.label, domain=request.domain,
    )
    if not (
        native_adapter().family == "macos" and settings.personal_mode
        and settings.macos_launchd_read_enabled and settings.macos_launchd_config_enabled
    ):
        return LaunchdConfigResult(**identity, rejected=True, error="disabled")
    timeout = min(settings.exec_timeout_s, 15.0)
    try:
        item = await asyncio.wait_for(
            asyncio.to_thread(
                _launchd_once, query_launchd_configuration, request.label, request.domain,
                deadline=time.monotonic() + timeout,
            ), timeout=timeout,
        )
        if item.label != request.label or item.domain != request.domain:
            raise ValueError("launchd configuration identity mismatch")
        return LaunchdConfigResult(
            **identity, service_type=item.service_type, run_at_load=item.run_at_load,
            keep_alive=item.keep_alive, binary_configured=item.binary_configured,
            arguments_configured=item.arguments_configured,
        )
    except TimeoutError:
        error = "timed_out"
    except (LaunchdQueryError, OSError, ValueError):
        error = "unavailable"
    except RuntimeError:
        error = "busy"
    return LaunchdConfigResult(**identity, rejected=True, error=error)


def _control_launchd_once(request, allowed, deadline):
    if not _LAUNCHD_QUERY_LOCK.acquire(blocking=False):
        raise LaunchdControlRejected("launchd busy")
    try:
        remaining = deadline - time.monotonic()
        if remaining < 0.1:
            raise LaunchdControlRejected("launchd deadline expired")
        return control_launchd(
            request.label, request.domain, request.action,
            expected_state=request.expected_state, expected_pid=request.expected_pid,
            approved=request.approved, allowed_services=allowed,
            timeout=min(remaining, 15.0), deadline=deadline,
        )
    finally:
        _LAUNCHD_QUERY_LOCK.release()


async def launchd_service_control(
    request: LaunchdControlRequest, settings: Settings,
) -> LaunchdControlResult:
    identity = dict(
        request_id=request.request_id, label=request.label,
        domain=request.domain, action=request.action,
    )
    if not (
        native_adapter().family == "macos" and settings.personal_mode
        and settings.macos_launchd_read_enabled and settings.macos_launchd_control_enabled
        and request.approved is True
    ):
        return LaunchdControlResult(
            **identity, outcome="rejected", dispatched=False, error="disabled",
        )
    try:
        allowed = settings.macos_launchd_control_services
    except ValueError:
        allowed = frozenset()
    if (request.domain, request.label) not in allowed:
        return LaunchdControlResult(
            **identity, outcome="rejected", dispatched=False, error="not_allowlisted",
        )
    timeout = min(settings.exec_timeout_s, 15.0)
    try:
        item = await asyncio.wait_for(
            asyncio.to_thread(
                _control_launchd_once, request, allowed, time.monotonic() + timeout,
            ), timeout=timeout,
        )
        return LaunchdControlResult(
            **identity, initial_state=item.initial_state, initial_pid=item.initial_pid,
            final_state=item.final_state, final_pid=item.final_pid,
            outcome=item.outcome, dispatched=item.dispatched,
            error="uncertain" if item.outcome == "uncertain" else None,
        )
    except LaunchdControlRejected:
        return LaunchdControlResult(
            **identity, outcome="rejected", dispatched=False, error="precondition",
        )
    except (TimeoutError, OSError, ValueError, RuntimeError):
        return LaunchdControlResult(**identity, outcome="uncertain", error="uncertain")


_SCM_QUERY_LOCK = Lock()


def _scm_once(operation, *args, **kwargs):
    # A caller timeout cannot cancel a blocking native SCM RPC. Reject
    # overlapping requests until the original worker has actually returned.
    if not _SCM_QUERY_LOCK.acquire(blocking=False):
        raise RuntimeError("Windows SCM query already active")
    try:
        return operation(*args, **kwargs)
    finally:
        _SCM_QUERY_LOCK.release()


async def windows_service_control(
    request: WindowsServiceControlRequest, settings: Settings,
) -> WindowsServiceControlResult:
    identity = dict(request_id=request.request_id, name=request.name, action=request.action)
    if not (
        native_adapter().family == "windows" and settings.personal_mode
        and settings.windows_scm_read_enabled and settings.windows_scm_control_enabled
        and request.approved
    ):
        return WindowsServiceControlResult(
            **identity, outcome="rejected", dispatched=False, error="SCM control disabled",
        )
    try:
        allowed = settings.windows_scm_control_services
    except ValueError:
        allowed = frozenset()
    if request.name.lower() not in allowed:
        return WindowsServiceControlResult(
            **identity, outcome="rejected", dispatched=False, error="service not allowlisted",
        )
    # Keep the same SCM lock as list/status/config even when a worker outlives
    # its caller. No retries, compensation, or new mutation on timeout.
    timeout = min(settings.exec_timeout_s, 30.0)
    deadline = time.monotonic() + timeout
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(
                _scm_once, control_service, request.name, request.action,
                expected_state=request.expected_state, approved=True,
                allowed_services=allowed, timeout=timeout, deadline=deadline,
            ), timeout=timeout,
        )
        return WindowsServiceControlResult(
            **identity, initial_state=result.initial_state, final_state=result.final_state,
            outcome=result.outcome, dispatched=result.dispatched,
        )
    except (ControlRejected, RuntimeError):
        return WindowsServiceControlResult(
            **identity, outcome="rejected", dispatched=False, error="SCM precondition failed",
        )
    except (TimeoutError, OSError, ValueError):
        return WindowsServiceControlResult(
            **identity, outcome="uncertain",
            error="SCM outcome unknown; reconcile state before retry",
        )


async def windows_service_config(
    request_id: str, name: str, timeout_s: float, *, enabled: bool = False,
) -> WindowsServiceConfigResult:
    if native_adapter().family != "windows" or not enabled:
        return WindowsServiceConfigResult(
            request_id=request_id, name=name, rejected=True, error="SCM configuration disabled",
        )
    try:
        item = await asyncio.wait_for(
            asyncio.to_thread(_scm_once, query_service_configuration, name), timeout=timeout_s,
        )
        config = WindowsServiceConfiguration(
            name=item.name, service_type=item.service_type, start_type=item.start_type,
            delayed_auto_start=item.delayed_auto_start, error_control=item.error_control,
            account_type=item.account_type, dependencies=list(item.dependencies),
            binary_configured=item.binary_configured,
        )
        return WindowsServiceConfigResult(request_id=request_id, name=name, configuration=config)
    except TimeoutError:
        error = "Windows SCM query timed out"
    except RuntimeError:
        error = "Windows SCM query already active"
    except (OSError, ValueError) as exc:
        code = getattr(exc, "winerror", None)
        error = f"Windows SCM config failed ({code})" if code else "Windows SCM config failed"
    return WindowsServiceConfigResult(
        request_id=request_id, name=name, rejected=True, error=error,
    )


async def list_windows_services(
    request_id: str, limit: int, timeout_s: float, *, windows_scm_enabled: bool = False,
) -> WindowsServiceListResult:
    if native_adapter().family != "windows" or not windows_scm_enabled:
        return WindowsServiceListResult(
            request_id=request_id, rejected=True, error="Windows SCM inspection disabled",
        )
    if not 1 <= limit <= 500:
        return WindowsServiceListResult(
            request_id=request_id, rejected=True, error="invalid Windows service list limit",
        )
    try:
        page = await asyncio.wait_for(
            asyncio.to_thread(_scm_once, enumerate_services, limit=limit), timeout=timeout_s,
        )
        return WindowsServiceListResult(
            request_id=request_id,
            services=[
                WindowsServiceInfo(
                    name=item.name, display_name=item.display_name, state=item.state,
                    pid=item.pid, service_type=item.service_type,
                )
                for item in page.services
            ],
            truncated=page.truncated,
        )
    except TimeoutError:
        return WindowsServiceListResult(
            request_id=request_id, error="Windows SCM query timed out",
        )
    except RuntimeError:
        return WindowsServiceListResult(
            request_id=request_id, rejected=True, error="Windows SCM query already active",
        )
    except (OSError, ValueError) as exc:
        code = getattr(exc, "winerror", None)
        error = f"Windows SCM list failed ({code})" if code else "Windows SCM list failed"
        return WindowsServiceListResult(request_id=request_id, rejected=True, error=error)


async def service_status(
    request_id: str, unit: str, timeout_s: float, *, windows_scm_enabled: bool = False,
) -> ServiceStatusResult:
    if native_adapter().family == "windows" and windows_scm_enabled:
        try:
            service = await asyncio.wait_for(
                asyncio.to_thread(_scm_once, query_service, unit), timeout=timeout_s,
            )
        except TimeoutError:
            return ServiceStatusResult(
                request_id=request_id, unit=unit, error="Windows SCM query timed out",
            )
        except RuntimeError:
            return ServiceStatusResult(
                request_id=request_id, unit=unit, rejected=True,
                error="Windows SCM query already active",
            )
        except (OSError, ValueError) as exc:
            # Do not leak native paths or messages; the operating system
            # enforces the caller's service query ACL.
            code = getattr(exc, "winerror", None)
            error = f"Windows SCM query failed ({code})" if code else "Windows SCM query failed"
            return ServiceStatusResult(
                request_id=request_id, unit=unit, rejected=True, error=error,
            )
        active = {
            "running": "active", "stopped": "inactive",
            "start_pending": "activating", "stop_pending": "deactivating",
            "paused": "inactive", "pause_pending": "deactivating",
            "continue_pending": "activating",
        }.get(service.state, "unknown")
        return ServiceStatusResult(
            request_id=request_id, unit=unit, id=service.name,
            load_state="loaded", active_state=active, sub_state=service.state, returncode=0,
        )
    if not SERVICE_UNIT_RE.fullmatch(unit):
        return ServiceStatusResult(
            request_id=request_id,
            unit=unit,
            rejected=True,
            error="invalid service unit name",
        )

    systemctl = shutil.which("systemctl") if native_adapter().supports_systemd else None
    if systemctl is None:
        return ServiceStatusResult(
            request_id=request_id,
            unit=unit,
            rejected=True,
            error="systemctl is not available",
        )

    properties = "Id,LoadState,ActiveState,SubState,UnitFileState,Description"
    process = await asyncio.create_subprocess_exec(
        systemctl,
        "show",
        unit,
        "--no-pager",
        f"--property={properties}",
        close_fds=True,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout_s)
    except TimeoutError:
        process.kill()
        await process.wait()
        return ServiceStatusResult(
            request_id=request_id,
            unit=unit,
            error="systemctl query timed out",
        )

    values: dict[str, str] = {}
    for line in stdout.decode("utf-8", errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key] = value

    error = None
    if process.returncode not in (0, None) and not values:
        error = stderr.decode("utf-8", errors="replace")[:512].strip() or "systemctl query failed"

    return ServiceStatusResult(
        request_id=request_id,
        unit=unit,
        id=values.get("Id"),
        description=values.get("Description"),
        load_state=values.get("LoadState"),
        active_state=values.get("ActiveState"),
        sub_state=values.get("SubState"),
        unit_file_state=values.get("UnitFileState"),
        returncode=process.returncode,
        error=error,
    )


def _terminate_process_sync(
    request_id: str,
    pid: int,
    expected_create_time_ms: int,
) -> ProcessTerminateResult:
    if pid == os.getpid():
        return ProcessTerminateResult(
            request_id=request_id,
            pid=pid,
            rejected=True,
            error="refusing to terminate the Agent process",
        )
    try:
        process = psutil.Process(pid)
        actual_create_time_ms = round(process.create_time() * 1000)
        if actual_create_time_ms != expected_create_time_ms:
            return ProcessTerminateResult(
                request_id=request_id,
                pid=pid,
                rejected=True,
                error="process identity changed since approval",
            )
        process.terminate()
        signal_sent = True
        try:
            process.wait(timeout=2)
            exited = True
        except psutil.TimeoutExpired:
            exited = False
        return ProcessTerminateResult(
            request_id=request_id,
            pid=pid,
            signal_sent=signal_sent,
            exited=exited,
        )
    except psutil.NoSuchProcess:
        return ProcessTerminateResult(
            request_id=request_id,
            pid=pid,
            rejected=True,
            error="process no longer exists",
        )
    except psutil.AccessDenied:
        return ProcessTerminateResult(
            request_id=request_id,
            pid=pid,
            rejected=True,
            error="permission denied",
        )


async def terminate_process(
    request_id: str,
    pid: int,
    expected_create_time_ms: int,
) -> ProcessTerminateResult:
    return await asyncio.to_thread(
        _terminate_process_sync,
        request_id,
        pid,
        expected_create_time_ms,
    )


def _signal_process_sync(
    request_id: str,
    pid: int,
    expected_create_time_ms: int,
    requested_signal: ProcessSignal,
) -> ProcessSignalResult:
    if pid == os.getpid():
        return ProcessSignalResult(
            request_id=request_id,
            pid=pid,
            signal=requested_signal,
            rejected=True,
            error="refusing to signal the Agent process",
        )
    signal_value = process_signal_value(requested_signal)
    if signal_value is None:
        return ProcessSignalResult(
            request_id=request_id,
            pid=pid,
            signal=requested_signal,
            rejected=True,
            error=f"signal is unavailable on this platform: {requested_signal}",
        )
    try:
        process = psutil.Process(pid)
        actual_create_time_ms = round(process.create_time() * 1000)
        if actual_create_time_ms != expected_create_time_ms:
            return ProcessSignalResult(
                request_id=request_id,
                pid=pid,
                signal=requested_signal,
                rejected=True,
                error="process identity changed since inspection",
            )
        process.send_signal(signal_value)
        try:
            process.wait(timeout=2)
            exited = True
        except psutil.TimeoutExpired:
            exited = False
        return ProcessSignalResult(
            request_id=request_id,
            pid=pid,
            signal=requested_signal,
            signal_sent=True,
            exited=exited,
        )
    except psutil.NoSuchProcess:
        return ProcessSignalResult(
            request_id=request_id,
            pid=pid,
            signal=requested_signal,
            rejected=True,
            error="process no longer exists",
        )
    except psutil.AccessDenied:
        return ProcessSignalResult(
            request_id=request_id,
            pid=pid,
            signal=requested_signal,
            rejected=True,
            error="permission denied",
        )


async def signal_process(
    request_id: str,
    pid: int,
    expected_create_time_ms: int,
    requested_signal: ProcessSignal,
) -> ProcessSignalResult:
    return await asyncio.to_thread(
        _signal_process_sync,
        request_id,
        pid,
        expected_create_time_ms,
        requested_signal,
    )


async def service_action(
    request_id: str,
    unit: str,
    action: ServiceAction,
    timeout_s: float,
) -> ServiceActionResult:
    if not SERVICE_UNIT_RE.fullmatch(unit):
        return ServiceActionResult(
            request_id=request_id,
            unit=unit,
            action=action,
            rejected=True,
            error="invalid service unit name",
        )

    systemctl = shutil.which("systemctl") if native_adapter().supports_systemd else None
    if systemctl is None:
        return ServiceActionResult(
            request_id=request_id,
            unit=unit,
            action=action,
            rejected=True,
            error="systemctl is not available",
        )

    process = await asyncio.create_subprocess_exec(
        systemctl,
        action,
        unit,
        "--no-pager",
        close_fds=True,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        _, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout_s)
    except TimeoutError:
        process.kill()
        await process.wait()
        return ServiceActionResult(
            request_id=request_id,
            unit=unit,
            action=action,
            error="systemctl action timed out",
        )

    error = None
    if process.returncode not in (0, None):
        error = stderr.decode("utf-8", errors="replace")[:512].strip() or "systemctl action failed"
    return ServiceActionResult(
        request_id=request_id,
        unit=unit,
        action=action,
        returncode=process.returncode,
        error=error,
    )
