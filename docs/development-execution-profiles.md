# Explicit development execution profile declarations

This foundation validates operator declarations, not execution requests.
No remote endpoint or executable resolution is introduced in this stage.

The local Agent configuration field
`COMMANDER_DEVELOPMENT_EXECUTION_PROFILES_JSON` defaults to an empty object.
It is separate from development environment inventory; discovery never grants
execution authority. Only Personal-mode POSIX Agents parse declarations.
An operator must explicitly choose a prefix within an explicit allowed root,
a bounded profile ID, and a subset of the supported tool identities (python,
pytest). This parser accepts at most 16 profiles and 64 KiB of JSON; duplicate
keys, unexpected fields, traversal and unsupported tool names are rejected.
A pytest declaration also requires the existing Python permission. The
implicit Personal-mode home boundary is not used as an explicit root.

Validation is lexical only. A successful declaration is not proof that the
prefix exists, is trusted, or contains a working interpreter. No command
is launched, no PATH is altered, and no configuration is remotely mutated.

Before any execution route is added, a separate review must establish
operator-controlled registration, verified filesystem identity and executable
resolution, independent Gateway and Agent policy checks, exact tool identity
binding, existing cwd/environment and timeout restrictions, approval handling
where required, audit coverage, and fail-closed behavior on stale profiles.
Do not treat an inventory name, a caller-supplied path, a symlink escape,
or a failed execution request as a source of new execution permission.
Windows, sessions and PTY integration are outside this initial scope.

## Python filesystem metadata inspection

For a declared prefix, the inspector opens each directory component without
following symlinks, including the prefix's bin directory. The prefix, bin and
final Python file must be owned by root or the Agent UID and must not be
group/world writable. The final file must be regular, owner-executable and
must not have setuid/setgid bits. Only same-directory Python basename aliases
are followed, at most eight hops; loops and external links are rejected.
Linux uses an O_PATH no-follow metadata handle; other supported POSIX
platforms use descriptor-relative stat. No file contents are read.

The returned local snapshot contains file identity and timestamps, not proof
of a valid Python binary. A missing file, unsafe metadata or inaccessible
path cannot be used as successful verification. Ordinary symlink-based venvs
with an external interpreter are intentionally not supported by this
inspection. It does not attest every ancestor's permissions, package content,
or prevent a subsequent replacement. Before launch, a separate design must
bind the verified identity to execution and recheck all applicable policies.
No execution route or live registration is introduced by this change.

## Pytest metadata association

The local inspector associates pytest only with the versioned Python basename
selected by the Python file inspector (for example python3.12). It examines
the same prefix's lib/python3.12/site-packages directory, using descriptor-
relative no-follow directory opens, trusted ownership and permissions, and
the existing bounded metadata scan limit. It requires a single numeric
pytest dist-info version and a regular pytest/__init__.py package marker.
Unregistered tools, unknown Python basename versions, missing packages,
conflicting versions, unsafe paths, and incomplete scans are distinguished.
The Python metadata snapshot is checked again before returning the result.

These are name and filesystem metadata checks, not verification of the
interpreter's runtime version or proof of a working pytest installation.
A plain unversioned interpreter is reported as unknown rather than guessed.
Neither Python nor pytest is invoked or imported, and no entry point,
execution route, or operational configuration is modified.

## Snapshot revalidation and replacement detection

The Python inspector records the prefix and bin directory metadata, each
alias's identity and target, and the final file's identity, ownership, mode,
size, mtime and ctime. It reopens the configured path without following
directory symlinks and compares a second observation before returning a
successful snapshot. Pytest association also checks the configured Python
path again after metadata collection. Access time is excluded from comparison.
Local revalidation rejects missing, changed or previously unsuccessful
snapshots. Same-inode edits, alias recreation, directory replacement, and
file replacement between observations are covered by regression tests.

This is conservative change detection, not atomic validation-and-execution:
changes after the last observation or between observations can still escape
detection. Ancestor ownership, file contents, dependencies and runtime import
paths are not attested. No file handle or executable path is returned to a
remote caller; no execution endpoint or policy exception is provided.

## Independent profile policy checks

The Gateway declaration is separate from the Agent prefix registry:
`COMMANDER_DEVELOPMENT_EXECUTION_GATEWAY_PROFILES_JSON` defaults to an
empty object. It maps explicit Agent IDs to profile IDs and a list of
permitted tool identities. It contains no executable paths. Both sides
default to denial without their own matching registration. Gateway policy
also intersects the existing generic command allowlist and any existing
per-Agent executable restrictions. The Agent independently checks its local
declarations, mode, platform, and applicable existing policies.
A pytest check requires permission for both pytest and python.
Malformed configurations and unknown identities fail closed; policy helpers
return bounded reason codes rather than configuration contents.

These policy-only helpers do not create or consume an approval, dispatch a
command, advertise an execution capability, or resolve a launch path.
A successful check is necessary but not sufficient for future execution.

## Retained metadata handle comparison (Linux)

The local binding check opens the already observed target with O_PATH,
O_NOFOLLOW and O_CLOEXEC, relative to the verified bin directory. It compares
the handle metadata against the expected snapshot, rechecks the configured
path while the handle is held, and compares the handle again. It returns
matched_metadata, stale or unavailable and closes the non-inheritable
descriptor on every exit. The tests use inert fixture files; no subprocess
or interpreter is launched.

This is a diagnostic primitive, not a secure launch engine. The descriptor is
never exposed or retained after the call, and a match does not authorize
execution or attest executable contents or runtime dependencies. A later
path-based launch would still have a race. Platforms without O_PATH return
unavailable rather than silently accepting a weaker binding check.

## Approval binding and audit projection (local contract)

The proposed operation identity is development.profile.execute. A versioned
canonical digest binds the Agent, registered profile, tool, snapshot digest,
arguments, cwd, environment overrides and effective timeout in milliseconds.
The environment is canonicalized by key and validated with the existing
override policy. Changed inputs produce a different approval target.
The existing in-memory ApprovalStore is tested using synthetic grants:
wrong operation or target does not authorize a request, and a successful
consume cannot be repeated. No new operation is accepted by the live
approval issuance API at this stage.

The audit projection records identifiers, the binding digest, argument and
environment counts, cwd presence and timeout, not raw arguments, cwd,
environment values or approval secrets. A digest is not encryption and
must not be treated as protection for low-entropy secrets. Production
integration must obtain the snapshot digest from independently verified
Agent evidence, validate effective context, use the existing authenticated
administrator issuance route and mandatory audit journal, and deny dispatch
on audit or approval failure. The helpers do not issue live grants, write
audit events, authorize execution or launch a process.

## Version probe readiness (local only)

The readiness helper composes the independent Agent policy, registered
prefix, Python or pytest metadata, and retained metadata handle comparison.
It produces a versioned SHA-256 binding of the Agent, declaration, tool,
Python metadata and pytest version hint only after all checks pass. It
rechecks the declaration after inspection. Failed checks expose no digest.
The digest is metadata evidence, not a signature or content-integrity hash,
and does not itself authorize a launch. In particular, pytest package
contents and dependencies are not bound by this digest.

An isolated copy-based QA venv can be used to compare metadata hints with
fixed local version commands. The QA invocation is external to this helper;
no process is launched by the helper, no arbitrary argv is accepted, and
no remote execution or approval endpoint is registered. External-interpreter
venv links remain unsupported by the metadata policy.

## Existing executor compatibility check

The compatibility helper compares the existing generic resolver's selected
Python path to the declared prefix and the observed file identity. It never
adds paths to lookup, changes settings, substitutes an executable, or
dispatches a process. An unresolved name remains unresolved, and a different
prefix is a mismatch even if it contains a hard link to the same inode.
A successful comparison is diagnostic evidence only.

A standalone QA process using the dedicated copy-based venv as its configured
search path exercised the existing execute_argv engine with fixed Python
and pytest version arguments. This is an isolated compatibility test, not
a new profile execution API. The existing production search path and
command policies are untouched. A future remote execution implementation
must still satisfy the approval, audit and execution-identity contract.

## In-process approval preflight

The local contract composes Gateway policy checks, freshly observed Agent
metadata, the existing one-use ApprovalStore and the mandatory persistent
audit journal. It accepts only fixed version-probe arguments, no caller
cwd or environment overrides, and a bounded timeout (at most five seconds
and no greater than the configured execution limit). A stale snapshot or
missing approval is denied before consumption. Mandatory audit failure
after consumption fails closed; the consumed grant is not restored.
Tests use isolated settings, inert fixture files and synthetic grants.

No live approval operation, HTTP endpoint, MCP tool or process dispatch
is added. The preflight status is not an execution authorization.
Remote integration would require authenticated Agent evidence tied to
the exact request and final execution context, and an independent
execution-time identity check. The test observation is not a substitute
for that boundary.

## Read-only Gateway/Agent readiness protocol

The opt-in `COMMANDER_DEVELOPMENT_PROFILE_READINESS_ENABLED` setting is
false by default on both sides. The Agent advertises
`diagnostics.profile_readiness` only on supported POSIX hosts with O_PATH
and valid nonempty local declarations. The authenticated Gateway POST
`/api/v1/agents/{agent_id}/diagnostics/profile-readiness` accepts only a
profile ID and a tool identity; extra fields are rejected. The Gateway and
Agent both enforce their independent declarations. The Gateway requires
the negotiated capability, matches the request ID, Agent ID, profile and
tool, verifies the connection is unchanged, and requires an audit record.
No local filesystem path or command arguments are returned. A digest is
present only for metadata_ready.

The response is an observation, not a grant or a signed attestation. No
approval is issued or consumed, no subprocess is started, and no execution
endpoint or MCP tool is introduced. The tests include an in-process
authenticated ASGI/WebSocket round trip, authorization denial, missing
capability, unexpected reply identities and invalid schema fields.

## MCP metadata readiness tool

The MCP tool `profile_readiness(agent_id, profile_id, tool)` forwards the
read-only request through the existing authenticated GatewayClient.
Only Python and pytest tool identities are accepted. The client validates
the Agent ID, request body, response schema and returned identity.
Both Gateway and Agent still require the default-off readiness setting
and their independent profile declarations. An unsupported or denied
request is an MCP error; no alternate execution path is attempted.
This tool never starts a process, consumes an approval, modifies PATH or
grants permission to run a command. The in-process MCP/ASGI/WebSocket
integration test exercises the registered tool and denial of an unknown
profile alongside the existing diagnostics.

## Current executor lookup status

Readiness now optionally reports python_lookup: match, unresolved,
mismatch, changed, or unavailable. This describes only the existing
Python resolver, including for a pytest profile, not a guarantee of
pytest command availability. The Agent repeats metadata checks after
the compatibility observation. The Gateway also rechecks authorization
before returning the response. No search path changes or executable
substitution occur. A match is not execution authorization.
