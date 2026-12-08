# Native Agent installer (experimental planning only)

Run remote-mcp-install plan after installing the development package. It emits
a JSON plan without writing files, running enrollment, starting processes,
registering tasks or changing existing deployments. The exit status reports
planning checks only; install_ready remains false.

The first scope is the ordinary user's Agent, not the Gateway or MCP server.
Existing Linux systemd deployment and release tooling remain unchanged.

| Host | Suggested user layout | Autostart design |
| --- | --- | --- |
| Linux | ~/.config and ~/.local | systemd user unit |
| Windows | %LOCALAPPDATA%/RemoteMCPCommander | current-user scheduled task |
| macOS | ~/Library/Application Support/RemoteMCPCommander | user LaunchAgent |

Paths are suggestions, not a migration or an authorization to overwrite.
The planner checks absolute paths, existing ancestors, file kinds, symlinks
and reparse attributes, and POSIX destination ownership and mode where
available. This is not handle-verified filesystem confinement; concurrent
replacement, parent ownership/permissions, volume and ACL verification remain
installation gates. Existing Linux current symlinks may be rejected by this
conservative new-install planner; do not alter them to satisfy the planner.
Windows redirected LocalAppData outside the current user's home is not supported
in this slice.

The subsequent installer must reuse trusted signed package/runtime verification,
explicitly select an OS/architecture, protect credentials without argv or
service-definition secrets, avoid root/elevation and overwrite, and run doctor
as the intended user before activation. Windows ACLs, protected POSIX parents,
native autostart registration, rollback and enrollment/reconnect E2E are not
implemented by this command. The current runtime lock targets CPython/Linux;
cross-platform wheelhouse support is a separate release gate.
