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

## Isolated credential storage primitives

The POSIX create-only token primitive accepts an existing mode-0700 directory
owned by the ordinary user. It walks ancestors using no-follow directory
handles, rejects group/world-writable ancestors or unrelated owners, stages
mode-0600 data, fsyncs it, and publishes using a no-replace hard link. The reader
uses the checked file descriptor, requires a single regular link and bounded
ASCII token content. Extended POSIX/macOS ACLs, filesystem-specific durability
and concurrent changes by the same UID or privileged actors remain separate
gates. A failed post-publication operation may leave a valid token; reconcile
before retry. The Windows inspection primitive checks a protected canonical
DACL with the process user as owner and explicit full-access ACE, optionally
SYSTEM and Administrators. It rejects unfamiliar ACLs rather than computing
arbitrary effective access. No Windows token creation or ACL change is made.
The native SID is obtained from the process token. Parent ACL validation and
secure native creation are required before Windows credential installation.
These modules are not wired to legacy enrollment or Agent token loading.

## Windows create-only credential storage

The isolated Windows primitive requires an existing canonical local fixed-drive
parent with a protected DACL owned by the current user. Creation supplies an
explicit SECURITY_ATTRIBUTES descriptor to CREATE_NEW; before writing any
token bytes it verifies the actual handle, owner, DACL and default data stream.
It writes and flushes a randomly named private stage, then publishes through
handle-based FileRenameInfo without replacement. Parent identity and DACL are
rechecked, and failure before publication deletes only the owned stage handle.
After publication, failure requires local review rather than automatic removal.
Reading verifies the same handle before and after a bounded read. SYSTEM and
Administrators retain access; same-user and privileged actors are not isolated.
Ancestor protection remains an operator precondition, not a general sandbox.
No ACL editing, directory creation API, enrollment integration or credential
rotation is included. Tests create temporary protected directories only.
