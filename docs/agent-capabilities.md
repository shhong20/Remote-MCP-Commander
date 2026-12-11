# Agent capabilities

Each Agent advertises a bounded capability list in its authenticated `hello` message. The Gateway exposes the list through `list_devices` and `device_info` so MCP clients can avoid trial-and-error calls on unsupported hosts.

Capability names are limited to 64 entries and 64 characters per entry using a lowercase dot-namespace format.

## Detection

Capabilities are derived locally when the Agent connection starts.

Always-available application paths include device ping, system health, TCP port lookup, process listing, and process termination. They still run with the Agent OS user's normal permissions.

Linux systemd status/action and logs require the respective trusted system
executables. Windows SCM status/list, configuration and control have separate
personal-mode opt-ins; control also needs a configured service allowlist.
macOS launchd status/list/configuration/control use separate capabilities and
local opt-ins; control additionally requires a non-root agent and configured
services. Neither native Windows nor macOS currently advertises service.logs.

POSIX filesystem capabilities require configured allowed roots; mutation and
archive creation/extraction additionally require personal mode. Git status
requires Git in the trusted path. Windows instead exposes opt-in verified
read/discovery/download operations, including UTF-8 line ranges and bounded
log tails, and separately gated approved create-only
upload and preparation/intent operations. Preparation and intent recording
do not execute a replacement or directory mutation. POSIX filesystem write,
archive, Git status and document-edit capabilities are not advertised on Windows.
PDF rendering/rewrite depend on the configured code's fixed native executable
locations.

Safe command execution/session capabilities require at least one configured safe-profile executable to resolve through the fixed trusted command path.

## Interpretation

A capability means the Agent can expose that operation path. It is not a promise that every target is accessible. For example, `process.terminate` may still fail against a process owned by another OS user, and `service.action` may still be denied by systemd/OS permissions.

Gateway policy remains authoritative in addition to Agent capability advertisement. Capability discovery never bypasses command allowlists, allowed roots, enrollment authentication, or external mutation approvals.

POSIX `command.pty` requires a resolvable executable in the dedicated PTY
allowlist. Windows may advertise `command.pty` and
`command.pty_windows_fixed` only for available, explicitly allowed fixed
ConPTY command types in personal mode with native ConPTY enabled. Neither
advertisement implies that Gateway policy or external start approval exists.
Windows native commands and ConPTY reject custom cwd and nonempty environment
overrides. See [Working directory support](working-directory.md).

Older Agents that omit the field remain compatible and appear with an empty capability list. This allows rolling upgrades without changing the existing WebSocket protocol all at once.


### Verified Windows line reads and tails

With the existing verified Windows read opt-in and configured roots,
`file.read_lines` and `file.tail` use the verified native handle, not a
path-based reopening. Line reads retain the configured small-file ceiling,
UTF-8 validation, line offsets and full-content SHA-256. Tail reads support
larger files by reading at most the requested suffix bytes plus one boundary
byte; `scanned_bytes` counts the suffix only. Incomplete leading lines are
discarded and insufficient complete lines are reported as truncated.
Both paths retain the existing rejection of reparse points, multiple hardlinks
and out-of-root paths. Files already open for incompatible writing or deletion
may be unavailable: the verified read sharing policy is unchanged. This is a
bounded snapshot, not a continuous log-follow stream. No mutation capability or
new command authorization is introduced.

### File metadata fields

The existing `file_info` result includes optional creation, access and
metadata-change timestamps, link count, hidden and Windows read-only
attributes, and filesystem-local identity fields. On POSIX, creation time
is returned only when exposed as birth time; ctime is metadata change time,
not creation time. Hidden means a dot-prefixed basename. On Windows, the
hidden and read-only flags come from native file attributes, not ACLs;
POSIX mode and metadata-change time remain unavailable. Filesystem and
file identifiers are opaque, local to a filesystem and not globally unique
or stable after deletion/recreation. Windows metadata is obtained from the
verified handle and retains reparse-point and hardlink rejection. Unsupported
fields are null; older responses remain compatible. No access permission or
mutation policy is changed.


### Windows file move preflight

`plan_windows_file_move` is available only in personal mode with the
existing verified-read and Windows directory-plan opt-ins and configured
roots. It checks a same-directory rename of an ordinary single-link file
(up to 16 MiB), the expected source SHA-256, default data stream, source
security, and an absent destination. The native handle identities and
source security digest contribute to a read-only plan digest. A plan is
not an authorization or guarantee of later success. It does not move,
copy, delete, or overwrite anything. Cross-directory and cross-root plans
are not supported in this first step. Existing local exclusive-maintenance
move requirements are unchanged; there is no remote commit route.
