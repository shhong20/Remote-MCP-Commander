# Command discovery

`list_commands` reports which structured command profiles are currently resolvable on one Agent.

The response contains only executable names, not absolute executable paths or the Agent PATH:

- `operation_mode`: `hardened` or `personal`
- `generic_available`: generic command profiles that currently resolve
- `generic_unavailable`: allowed profiles that are not currently resolvable
- `pty_available`: PTY executable profiles that currently resolve
- `pty_unavailable`: PTY profiles that are configured but not resolvable

Discovery does not change any allowlist or permission. Execution still passes through the existing Gateway and Agent policy checks. Older Agents that do not advertise `command.discovery` fail closed at the Gateway.

In Personal mode this lets the client choose among the actual installed tools instead of repeatedly probing names such as `rg`, `pytest`, `docker`, or `node` and learning availability from command failures.

## Development profile diagnostics

New Agents include a fixed-size `generic_diagnostics` map for Conda, Python,
pytest, Ollama, and nvidia-smi. States describe the current profile, not
host-wide installation status:

- `available`: configured and resolvable.
- `configured_unresolved`: configured but not found through trusted lookup.
- `not_registered`: no configured profile; no lookup performed.
- `not_permitted_by_mode`: excluded by the current operating mode.

No paths, PATH values, or environment contents are returned. This does not
register new executables or change execution policy. Older Agents omit the map.

Agent one-shot command results also carry an optional `error_code` for
policy rejection, operator allowlist rejection, unresolved profiles, invalid
execution context, launch failure and timeouts. Existing error text and
rejection semantics remain intact. The MCP one-shot command and batch command surfaces also classify Gateway
HTTP failures and transport failures into structured unsuccessful results.
These fields do not grant new execution permissions.

An optional error_detail_code distinguishes invalid working directories,
environment overrides, native options, session-only commands and saturated
one-shot capacity. The original error_code and rejection behavior remain
unchanged. Older payloads may omit the detail. An unresolved executable
means the existing trusted lookup failed; it is not proof that the tool
is absent from the machine. No alternate lookup or automatic retry occurs.


## Optional development environment inventory

The operator may configure `COMMANDER_DEVELOPMENT_ENVIRONMENT_ROOTS_JSON`
with an array of absolute local Conda prefixes or individual venv directories.
Each must be within an explicit `COMMANDER_ALLOWED_ROOTS_JSON` entry; the
implicit Personal-mode home root is not sufficient. Defaults are disabled.
No settings are changed by a discovery request.

On POSIX the inventory is enabled only on Personal-mode agents supporting
directory descriptors and no-follow opens. It inspects at most 8 configured
roots, 32 candidate environments and 512 entries per structural directory.
Python library directory and package metadata scans use a separate 8192-entry per-directory limit and
a shared 65536-entry budget per inventory; only matching metadata names
are inspected for file type. It examines
a Conda prefix and immediate children of its envs directory. An explicit
venv is recognized by its regular pyvenv.cfg marker. Symlinks are not
followed. Package contents and executables are not opened. For venvs, only
a bounded regular pyvenv.cfg file is read, and only the numeric version
field is retained. A partial result indicates skipped/unreadable or capped enumeration.

Results contain root indices, bounded environment names, environment type,
and Python/pytest version hints from Conda package metadata filenames,
venv configuration, and pytest dist-info directory names. Up to eight
Python library directories per environment are inspected. These are
inventory hints, not proof of working interpreters or package integrity.
Only standard POSIX lib/pythonX.Y/site-packages layouts are inspected;
editable and nonstandard installations may not be detected.
Absolute paths, PATH values and configuration contents are omitted.

Inventory never registers a command, runs a Python interpreter, invokes
Conda, alters PATH or overrides any execution or approval policy.

Windows inventory additionally requires the existing verified-read opt-in
(COMMANDER_WINDOWS_VERIFIED_READ_ENABLED) and Personal mode. Only explicit
local fixed-drive roots are inspected with the existing verified native
directory and file-handle readers. Reparse points and ambiguous paths remain
rejected. Windows uses Lib/site-packages and conda-meta with the existing
500-entry native listing limit, at most 8 roots and 32 candidate environments.
Clipped or unreadable scans are partial. No executable permissions change.


## Gateway and MCP command failures

The MCP execute result distinguishes Agent command errors from failures at
the Gateway or MCP-to-Gateway transport boundary. For the latter it includes
an error_code, error_source, optional gateway_status_code and a local
correlation ID (not a confirmed Agent request ID). Raw HTTP error bodies
and transport exception messages are not forwarded in these command results.

Authentication, policy denial, unavailable agent/route, missing capability,
and request validation are classified using HTTP status. Gateway and transport
timeouts, unexpected responses and service failures may leave the remote
execution outcome unknown; execution_outcome_unknown is set in that case.
The result has no returncode and must not be interpreted as command success.
No automatic retry is attempted. In particular, do not repeat a mutation
just because its response was lost.

For execute_many, a Gateway or transport failure is isolated to the affected
item. Its result remains null, its legacy status_code/error fields are
retained with sanitized messages, and its failure field contains the typed
command failure. Other items preserve input order and execute under their
existing policies. This change covers one-shot and batch commands, not every
MCP tool or client-side platform failure.
