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
rejection semantics remain intact. Gateway transport errors are separate;
this field does not classify them or grant new execution permissions.


## Optional POSIX development environment inventory

The operator may configure `COMMANDER_DEVELOPMENT_ENVIRONMENT_ROOTS_JSON`
with an array of absolute local Conda prefixes or individual venv directories.
Each must be within an explicit `COMMANDER_ALLOWED_ROOTS_JSON` entry; the
implicit Personal-mode home root is not sufficient. Defaults are disabled.
No settings are changed by a discovery request.

The inventory is enabled only on Personal-mode POSIX agents supporting
directory descriptors and no-follow opens. It inspects at most 8 configured
roots, 32 candidate environments and 512 entries per directory. It examines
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
Conda, alters PATH or overrides any execution or approval policy. Windows
inventory is intentionally disabled pending a native verified implementation.
