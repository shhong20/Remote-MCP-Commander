# Working directory support

On supported POSIX agents (Linux/WSL and macOS), Remote MCP Commander v0.32.0 allows `execute`, `start_command`, and `start_pty` to accept an optional `cwd`.

The Agent resolves the requested working directory before process creation and requires the canonical directory to stay inside one of the configured allowed roots. Relative paths and allowed-root escapes are rejected. A symlink that resolves outside an allowed root is therefore rejected as well.

Supported POSIX Agents advertise the `command.cwd` capability when filesystem roots are available. The Gateway requires that capability whenever a caller supplies `cwd`, preventing older Agents from silently ignoring the new field during rolling upgrades.

For PTY sessions, the one-use approval target binds both the exact argv and the exact requested cwd. Omitting cwd preserves the legacy argv-only approval target for backward compatibility.

Example MCP calls:

```text
execute(agent_id="server-01", argv=["pytest", "-q"], cwd="/home/ubuntu/project")
start_command(agent_id="server-01", argv=["npm", "test"], cwd="/home/ubuntu/project/web")
```

Command-session cancellation also terminates the POSIX process group so descendants created by shell commands do not survive cancellation or timeout.

## Windows native boundary

Native Windows agents do not advertise `command.cwd` or `command.env`.
The Gateway rejects caller-supplied cwd when the capability is absent.
Native command validation independently rejects custom cwd and nonempty
environment overrides, including in personal mode. The native Job Object
launcher uses the system directory and a minimal environment; native ConPTY
has its own fixed command policy. Windows workspace read capabilities do not
authorize process execution from that workspace.

A future cwd implementation needs an explicit threat model for DLL and
configuration discovery, a protected launch directory, native path and
directory identity validation, and per-operation policy and approval review.
Root confinement alone cannot establish safe process loading. Native tests
must cover reparse points, directory replacement, dependency search,
one-shot/session/PTY parity and failure without a fallback launcher before
any capability is advertised. This document does not enable custom cwd.
