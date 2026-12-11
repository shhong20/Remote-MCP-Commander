"""Native Agent installation planning and isolated credential directory preparation."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from remote_mcp_commander.agent.credential_store import create_private_directory
from remote_mcp_commander.agent.platform_adapter import native_adapter


@dataclass(frozen=True)
class InstallPaths:
    application: str
    configuration: str
    credential: str
    state: str
    autostart: str


@dataclass(frozen=True)
class InstallCheck:
    name: str
    status: str
    detail: str


def native_paths(family: str, home: Path, *, local_app_data: Path | None = None) -> InstallPaths:
    """Suggested per-user layout; never use these paths to write in this phase."""
    if not home.is_absolute():
        raise ValueError("absolute home required")
    if family == "windows":
        if local_app_data is None or not local_app_data.is_absolute():
            raise ValueError("absolute LocalAppData required")
        if not local_app_data.is_relative_to(home):
            raise ValueError("LocalAppData outside home is not supported")
        root = local_app_data / "RemoteMCPCommander"
        config = root / "config"
        return InstallPaths(
            str(root / "runtime"), str(config / "agent.env"),
            str(config / "agent-token"), str(root / "state"),
            "Task Scheduler: RemoteMCPCommander Agent (current user)",
        )
    if family == "macos":
        root = home / "Library" / "Application Support" / "RemoteMCPCommander"
        config = root / "config"
        return InstallPaths(
            str(root / "runtime"), str(config / "agent.env"),
            str(config / "agent-token"), str(root / "state"),
            str(home / "Library" / "LaunchAgents" / "org.remote-mcp-commander.agent.plist"),
        )
    if family == "linux":
        config = home / ".config" / "remote-mcp-commander"
        return InstallPaths(
            str(home / ".local" / "share" / "remote-mcp-commander" / "current"),
            str(config / "agent.env"), str(config / "agent-token"),
            str(home / ".local" / "state" / "remote-mcp-commander"),
            str(home / ".config" / "systemd" / "user" / "remote-mcp-agent.service"),
        )
    raise ValueError("unsupported native platform")


def _unsafe_component(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def inspect_destination(path: Path, *, directory: bool, uid: int | None) -> InstallCheck:
    """Inspect existing ancestors without creating files or following symlinks."""
    if not path.is_absolute() or ".." in path.parts:
        return InstallCheck("destination", "fail", "invalid absolute destination")
    # On POSIX check ancestors from root downward, avoiding a known link.
    chain = [*reversed(path.parents), path]
    for component in chain:
        try:
            info = component.lstat()
        except FileNotFoundError:
            return InstallCheck("destination", "pass", "new destination; not created")
        except OSError:
            return InstallCheck("destination", "fail", "destination metadata unavailable")
        if _unsafe_component(info):
            return InstallCheck("destination", "fail", "symlink or reparse point")
        is_final = component == path
        if not is_final or directory:
            if not stat.S_ISDIR(info.st_mode):
                return InstallCheck("destination", "fail", "directory required")
        elif not stat.S_ISREG(info.st_mode):
            return InstallCheck("destination", "fail", "regular file required")
        if is_final and uid is not None:
            if info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077:
                return InstallCheck("destination", "fail", "owner-only destination required")
    return InstallCheck("destination", "warn", "existing destination; no overwrite authorized")


def build_plan() -> dict:
    adapter = native_adapter()
    family = adapter.family
    checks = []
    paths = None
    if family not in {"linux", "windows", "macos"}:
        checks.append(InstallCheck("platform", "fail", "unsupported native platform"))
    else:
        checks.append(InstallCheck("platform", "pass", family))
    uid = os.getuid() if os.name != "nt" else None
    if uid is not None and (uid == 0 or uid != os.geteuid()):
        checks.append(InstallCheck("identity", "fail", "ordinary non-root user required"))
    else:
        checks.append(InstallCheck("identity", "pass", "current-user installation scope"))
    if sys.version_info < (3, 11):  # noqa: UP036 - installer preflight for source execution
        checks.append(InstallCheck("python", "fail", "Python 3.11 or newer required"))
    elif sys.prefix == sys.base_prefix:
        checks.append(InstallCheck("python", "warn", "dedicated virtual environment required"))
    else:
        checks.append(InstallCheck("python", "pass", "virtual environment detected"))
    try:
        home = Path.home()
        local = os.environ.get("LOCALAPPDATA") if family == "windows" else None
        paths = native_paths(family, home, local_app_data=Path(local) if local else None)
    except (OSError, RuntimeError, ValueError):
        checks.append(InstallCheck("layout", "fail", "native user layout unavailable"))
    if paths is not None:
        for name, value, directory in (
            ("application", paths.application, True),
            ("configuration", paths.configuration, False),
            ("credential", paths.credential, False),
            ("state", paths.state, True),
        ):
            item = inspect_destination(Path(value), directory=directory, uid=uid)
            checks.append(InstallCheck(name, item.status, item.detail))
        if family != "windows":
            item = inspect_destination(Path(paths.autostart), directory=False, uid=uid)
            checks.append(InstallCheck("autostart_path", item.status, item.detail))
    # These gates intentionally cannot pass in the read-only planning slice.
    checks.append(InstallCheck(
        "credential_protection", "warn",
        "Windows ACL verification required" if family == "windows"
        else "private parent ownership and permissions must be verified before install",
    ))
    checks.append(InstallCheck("artifact_trust", "warn", "signed runtime verification required"))
    checks.append(InstallCheck("autostart", "warn", "registration is not implemented"))
    return {
        "platform": family, "mode": "read_only_plan",
        "ok": not any(check.status == "fail" for check in checks),
        "install_ready": False,
        "paths": asdict(paths) if paths is not None else None,
        "checks": [asdict(check) for check in checks],
    }


def _load_payload_manifest(path: Path) -> dict[str, str]:
    """Read bounded, untrusted JSON; the independent digest authenticates its contents."""
    if not path.is_absolute() or not path.is_file():
        raise ValueError("explicit absolute manifest file required")
    with path.open("rb") as stream:
        raw = stream.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("manifest exceeds CLI size bound")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate manifest field")
            result[key] = value
        return result

    parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if (
        not isinstance(parsed, dict) or set(parsed) != {"schema_version", "files"}
        or type(parsed["schema_version"]) is not int or parsed["schema_version"] != 1
        or not isinstance(parsed["files"], dict)
        or not 1 <= len(parsed["files"]) <= 20_000
        or any(not isinstance(value, str) for value in parsed["files"].values())
    ):
        raise ValueError("invalid bootstrap payload manifest schema")
    return parsed["files"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Native user Agent installation preparation")
    parser.add_argument(
        "command", choices=(
            "plan", "prepare-credentials", "stage-runtime", "install-candidate", "audit-candidate",
            "activation-preflight", "probe-gateway-health", "preview-autostart",
            "prepare-review", "verify-review", "prepare-service", "verify-service",
        ),
    )
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--runtime-bundle", type=Path)
    parser.add_argument("--package-bundle", type=Path)
    parser.add_argument("--trusted-package-keys", type=Path)
    parser.add_argument("--trusted-runtime-keys", type=Path)
    parser.add_argument("--expected-inventory-sha256")
    parser.add_argument("--credential", type=Path)
    parser.add_argument("--agent-id")
    parser.add_argument("--gateway-ws")
    parser.add_argument("--expected-base-sha256")
    parser.add_argument("--expected-launcher-sha256")
    parser.add_argument("--bootstrap-payload-manifest", type=Path)
    parser.add_argument("--expected-payload-manifest-sha256")
    parser.add_argument("--require-exact-bootstrap-prefix", action="store_true")
    parser.add_argument("--config-directory")
    parser.add_argument("--state-directory", type=Path)
    parser.add_argument("--expected-review-sha256")
    parser.add_argument("--service-directory", type=Path)
    args = parser.parse_args(argv)
    service_commands = {"prepare-service", "verify-service"}
    review_commands = {"prepare-review", "verify-review"} | service_commands
    manifest_options = {}
    if args.require_exact_bootstrap_prefix and args.bootstrap_payload_manifest is None:
        parser.error("exact bootstrap prefix coverage requires a manifest")
    if (args.bootstrap_payload_manifest is None) != (
        args.expected_payload_manifest_sha256 is None
    ):
        parser.error("both bootstrap payload manifest inputs are required")
    if args.bootstrap_payload_manifest is not None:
        if args.command not in review_commands | {"activation-preflight"}:
            parser.error("bootstrap payload manifest requires preflight, review or service")
        if args.expected_base_sha256 is None or args.expected_launcher_sha256 is None:
            parser.error("bootstrap payload manifest requires both bootstrap digests")
        try:
            manifest_options = {
                "bootstrap_payload_manifest": _load_payload_manifest(
                    args.bootstrap_payload_manifest,
                ),
                "expected_payload_manifest_sha256": args.expected_payload_manifest_sha256,
            }
            if args.require_exact_bootstrap_prefix:
                manifest_options["require_exact_bootstrap_prefix"] = True
        except (OSError, ValueError, RecursionError):
            parser.error("bootstrap payload manifest rejected")
    if args.command in review_commands:
        from remote_mcp_commander.native_install_review import installation_review_cli

        required = {
            "state_directory": args.state_directory, "destination": args.directory,
            "runtime_bundle": args.runtime_bundle, "package_bundle": args.package_bundle,
            "trusted_package_keys": args.trusted_package_keys,
            "trusted_runtime_keys": args.trusted_runtime_keys,
            "expected_inventory_sha256": args.expected_inventory_sha256,
            "expected_base_sha256": args.expected_base_sha256,
            "expected_launcher_sha256": args.expected_launcher_sha256,
            "credential": args.credential, "agent_id": args.agent_id,
            "gateway_ws": args.gateway_ws,
        }
        if any(value is None for value in required.values()) or args.config_directory is not None:
            parser.error(
                "review requires all preflight inputs, bootstrap digests and state directory",
            )
        required.update(manifest_options)
        is_service = args.command in service_commands
        if is_service != (args.service_directory is not None):
            parser.error("service-directory is required only for service commands")
        verify = args.command in {"verify-review", "verify-service"}
        if (verify or is_service) != (args.expected_review_sha256 is not None):
            parser.error("independent review digest required for verify and service commands")
        if verify or is_service:
            required["expected_review_sha256"] = args.expected_review_sha256
        if is_service:
            from remote_mcp_commander.native_service_stage import service_definition_cli

            result = service_definition_cli(
                verify=verify, service_directory=args.service_directory, **required,
            )
        else:
            result = installation_review_cli(verify=verify, **required)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["ok"] else 1
    if args.service_directory is not None:
        parser.error("service-directory requires a service command")
    if args.state_directory is not None or args.expected_review_sha256 is not None:
        parser.error("review arguments require a review command")
    if args.command == "preview-autostart":
        from remote_mcp_commander.native_autostart import native_autostart_preview

        if args.directory is None or args.config_directory is None or any(
            item is not None for item in (
                args.runtime_bundle, args.package_bundle, args.trusted_package_keys,
                args.trusted_runtime_keys, args.credential, args.agent_id, args.gateway_ws,
                args.expected_inventory_sha256, args.expected_base_sha256,
                args.expected_launcher_sha256,
            )
        ):
            parser.error("preview-autostart requires only directory and config-directory")
        result = native_autostart_preview(
            candidate=str(args.directory), config_directory=args.config_directory,
        )
        print(json.dumps(result, sort_keys=True))
        return 0 if result["ok"] else 1
    if args.config_directory is not None:
        parser.error("config-directory requires preview-autostart")
    if args.command == "probe-gateway-health":
        import asyncio

        from remote_mcp_commander.native_gateway_health import probe_gateway_health

        if args.agent_id is None or args.gateway_ws is None or any(item is not None for item in (
            args.directory, args.runtime_bundle, args.package_bundle, args.trusted_package_keys,
            args.trusted_runtime_keys, args.credential, args.expected_inventory_sha256,
            args.expected_base_sha256, args.expected_launcher_sha256,
        )):
            parser.error("probe-gateway-health requires only Agent ID and Gateway address")
        try:
            result = asyncio.run(probe_gateway_health(args.agent_id, args.gateway_ws))
        except ValueError:
            result = {"ok": False, "gateway_health": False, "agent_authenticated": False}
        print(json.dumps(result, sort_keys=True))
        return 0 if result["ok"] else 1
    if args.command != "activation-preflight" and any(item is not None for item in (
        args.expected_base_sha256, args.expected_launcher_sha256,
    )):
        parser.error("bootstrap digests require activation-preflight")
    activation = (args.credential, args.agent_id, args.gateway_ws)
    if args.command != "activation-preflight" and any(item is not None for item in activation):
        parser.error("activation arguments require activation-preflight")
    if args.expected_inventory_sha256 is not None and args.command not in {
        "audit-candidate", "activation-preflight",
    }:
        parser.error("expected inventory digest requires audit or preflight")
    inputs = {
        "runtime_bundle": args.runtime_bundle, "package_bundle": args.package_bundle,
        "trusted_package_keys": args.trusted_package_keys,
        "trusted_runtime_keys": args.trusted_runtime_keys,
    }
    if args.command in {
        "stage-runtime", "install-candidate", "audit-candidate", "activation-preflight",
    }:
        from remote_mcp_commander.native_activation import activation_preflight_cli
        from remote_mcp_commander.native_candidate import install_candidate_cli
        from remote_mcp_commander.native_candidate_audit import audit_candidate_cli
        from remote_mcp_commander.native_stage import stage_runtime_cli

        if args.directory is None or any(value is None for value in inputs.values()):
            parser.error("runtime command requires a destination and four explicit input paths")
        if args.command == "activation-preflight":
            if args.expected_inventory_sha256 is None or any(item is None for item in activation):
                parser.error(
                    "activation-preflight requires digest, credential, Agent ID and Gateway",
                )
            result = activation_preflight_cli(
                destination=args.directory, **inputs,
                expected_inventory_sha256=args.expected_inventory_sha256,
                credential=args.credential, agent_id=args.agent_id, gateway_ws=args.gateway_ws,
                expected_base_sha256=args.expected_base_sha256,
                expected_launcher_sha256=args.expected_launcher_sha256,
                **manifest_options,
            )
        elif args.command == "audit-candidate":
            result = audit_candidate_cli(
                destination=args.directory, **inputs,
                expected_inventory_sha256=args.expected_inventory_sha256,
            )
        else:
            operation = (
                stage_runtime_cli if args.command == "stage-runtime" else install_candidate_cli
            )
            result = operation(destination=args.directory, **inputs)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["ok"] else 1
    if any(value is not None for value in inputs.values()):
        parser.error("bundle and trust paths require a runtime command")
    if args.command == "prepare-credentials":
        if args.directory is None:
            parser.error("prepare-credentials requires an explicit absolute directory")
        try:
            create_private_directory(args.directory)
        except (OSError, ValueError):
            print(json.dumps({"ok": False, "status": "rejected_or_requires_local_review"}))
            return 1
        print(json.dumps({"ok": True, "status": "private_directory_created"}))
        return 0
    if args.directory is not None:
        parser.error("--directory is only valid with prepare-credentials")
    plan = build_plan()
    print(json.dumps(plan, ensure_ascii=True, sort_keys=True))
    return 0 if plan["ok"] else 1


def run() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    run()
