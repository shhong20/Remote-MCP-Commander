# Native cross-platform roadmap

Status: foundation only; native Windows and macOS are not yet supported releases.
Linux/WSL behavior and the existing gateway protocol remain unchanged.

## Target architecture

Keep one MCP server and Gateway, with outbound authenticated native Agents.
Introduce platform adapters behind shared tool contracts, rather than translating
arbitrary shell commands or forking the entire Agent. Advertise only capabilities
verified on the actual host. Unknown platforms fail closed for unsupported actions.

| Surface | Linux / WSL | Windows | macOS |
| --- | --- | --- | --- |
| Host metrics | psutil | psutil | psutil |
| Native commands | POSIX argv | verified absolute executable, Windows argv | POSIX argv |
| Interactive terminal | POSIX PTY | ConPTY | POSIX PTY |
| Process lifecycle | process group | Job Object | process group |
| Service status/action | systemd where available | SCM | launchd |
| Service logs | journal | Event Log (bounded, scoped) | unified log (bounded, scoped) |
| Startup | systemd user | Task Scheduler / user session | LaunchAgent |
| Credentials | owner-only file | user-scoped ACL / credential storage | owner-only file / Keychain |

The first-class targets are Linux, Windows and macOS. FreeBSD and other platforms
are candidates, not support claims. WSL remains a separate Linux device, not a
substitute for a Windows Agent. Validate x64 and ARM64 independently.

## Delivery gates

1. Native import, system metrics, process identity and existing Linux regression;
   run the initial three-OS smoke matrix without weakening the existing full CI.
2. Secure native executable resolution and environment, process lifecycle and
   cancellation. Windows must not resolve from the current directory implicitly,
   execute batch files as shell strings, or inherit gateway credentials.
3. Filesystem conformance: drive-relative paths, UNC paths, device namespaces,
   alternate data streams, case-insensitive comparisons, junctions/reparse points,
   symlink escapes, atomic writes and races. Deny unsupported unsafe cases until
   conformance tests pass. Do not advertise native file mutation as supported yet.
4. Native terminal, services and logs; maintain the existing per-agent policy,
   operator approval and audit boundaries. Never elevate automatically.
5. Native installation, user-scoped autostart, credential ACLs and signed
   OS/architecture-specific release artifacts. Test real enrollment, reconnect,
   revocation, command cancellation and rollback against each target OS.

## Phase 1 scope

Use the native system-volume root for health metrics and tolerate platforms without
SIGKILL in signal lookup. Add native smoke tests. This is not Windows command,
filesystem security, PTY, service-management or installation support. Keep the
existing deployment in place until the end-to-end gates pass.

## Phase 2: shared native platform adapter (initial slice)

`agent/platform_adapter.py` selects Linux, macOS, Windows or other using native
runtime identity and centralizes system volume semantics and platform support
for the existing POSIX PTY and systemd implementations. The systemd status,
action and log dispatch paths reject non-Linux hosts, even if a similarly named
executable happens to exist. No new command, service, or mutation permissions
are granted. Windows ConPTY, SCM, filesystem conformance and native executable
resolution remain separate implementation gates.

## Phase 3: initial native command engine

Windows generic execution initially supports only argument-free `hostname` and
`whoami` through native system-directory APIs. The same restriction applies to
one-shot commands and command sessions, including Personal mode. Windows PATH,
current directory, PATHEXT, batch wrappers, arbitrary arguments, custom working
directories and environment overrides are not used. The existing dual policy
checks remain mandatory. Native shell/interpreter support and Job Object process
tree lifecycle are intentionally deferred until their security and cancellation
contracts are verified. No new privileges are introduced.
