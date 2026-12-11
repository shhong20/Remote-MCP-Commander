# Read-only accelerator status reports

The accelerator report parser normalizes already-authorized status data.
The parser is pure; a separate opt-in collector and endpoint provide status.
It does not run Ollama, submit inference, load or unload a model, start a
service, issue a GPU command, or connect to a network endpoint.

## Ollama

Optional model metadata includes family, parameter size and quantization
level from the existing status responses. Loaded models may additionally
report their current context length; this is not the model maximum. Missing
fields remain unknown, and invalid nonempty values mark the report partial.
Only bounded allowlisted metadata is retained. No additional HTTP requests
or model operations are introduced.

The accepted inputs are status objects corresponding to version, installed
model inventory, and currently loaded model inventory. Installed and loaded
lists remain separate. Size and VRAM fields are bytes when present.
An unavailable response is different from an empty successful inventory.
Only bounded model identifiers, numeric sizes and a version are retained.

## NVIDIA

The parser accepts bounded CSV status reports with the following columns:
- GPU: index, UUID, total memory, used memory, free memory.
- Compute process: GPU UUID, PID, used GPU memory.

Memory values are MiB; unknown or unsupported values are null, not zero.
Reports are joined by GPU UUID rather than ordinal GPU index. A process on
an unknown GPU, invalid row, or clipped report results in partial status.
No process arguments, usernames or model contents are retained.

## Integration boundary

The MCP tool `accelerator_status(agent_id)` requests status only.
The Gateway requires its existing control-token authentication, Personal mode,
an explicit agent ID in `COMMANDER_ACCELERATOR_STATUS_AGENT_IDS_JSON`, and
the corresponding operator opt-in on both Gateway and Agent:
`COMMANDER_OLLAMA_STATUS_ENABLED` and `COMMANDER_NVIDIA_STATUS_ENABLED`.
All default to disabled (or an empty allowlist). Old Agents without the
advertised diagnostic capability are not queried.

The Ollama collector only issues GET requests to the three status endpoints
at the fixed loopback origin 127.0.0.1:11434. Redirects, proxy environment
settings, caller-provided URLs, and inference endpoints are not used.
NVIDIA collection invokes only two fixed query argument lists through the
existing executor, with the existing Gateway and Agent executable policies.
Each query has a bounded response and a three-second timeout. There is no
arbitrary command parameter and no new generic execution profile.

A null subsection means not enabled or unsupported; an unavailable report
means a status query failed. Installed model sizes and aggregate VRAM do
not identify the exact GPU allocation of each model. GPU process reports
cover compute processes, not necessarily every source of GPU memory usage.
The mocked integration tests do not certify live driver/API availability.
No new execution profiles or privileges are granted by this change.


## Protocol integration regression

The in-process ASGI/WebSocket regression uses the real Gateway authentication,
Agent hello and response routing, Agent diagnostic handler, Gateway client,
and MCP tool response schemas. The fixture supplies synthetic accelerator
reports; no listening socket, production credentials, or inference request
is used. Live collector validation and deployed transport verification are
separate checks.
