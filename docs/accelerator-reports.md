# Read-only accelerator status reports

The accelerator report parser normalizes already-authorized status data.
It is a pure parser, not an Agent/Gateway execution endpoint or a collector.
It does not run Ollama, submit inference, load or unload a model, start a
service, issue a GPU command, or connect to a network endpoint.

## Ollama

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

A subsequent read-only collector must preserve the existing operator
authorization, use a bounded fixed status-query surface, and keep unavailable,
empty and malformed responses distinct. Collection is not implemented here.
No new execution profiles or privileges are granted by this change.
