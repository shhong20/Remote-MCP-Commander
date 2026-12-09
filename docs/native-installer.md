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


## Opt-in native credential directory and enrollment

Use remote-mcp-install prepare-credentials --directory ABSOLUTE_PATH to
create exactly one absent child under an existing, verified private parent.
This deliberately does not recursively create the installation layout, change
an existing ACL, or migrate credentials. POSIX mode 0700 and Windows protected
DACL creation are verified after creation; failure may leave a new directory
requiring local review. Existing destinations are never overwritten.

Set COMMANDER_NATIVE_CREDENTIAL_STORAGE_ENABLED=true and
COMMANDER_AGENT_TOKEN_FILE to the absolute new token path in the prepared
directory. Inline COMMANDER_AGENT_TOKEN must be empty. With these settings,
remote-mcp-enroll prompts for the pairing code instead of accepting it on
the command line, preflights the absent token destination, claims against a
secure Gateway origin (loopback HTTP for development only), validates returned
Agent identity, and uses the native create-only backend. Agent startup and
doctor use the same protected reader with no fallback to legacy storage.
The option is disabled by default. A successful remote claim followed by
local write failure requires operator reconciliation/revocation, not a retry.
The existing parent must be provisioned by the operator; extended ACL and
ancestor protection remain prerequisites. No actual installation, service
activation or credential migration is performed by this feature.

Native runtime target inspection and experimental macOS lock support are now
available. Windows runtime intake remains deliberately disabled until its trust
path verification is implemented. Neither is an installer activation gate pass.


## Protected runtime staging (experimental)

remote-mcp-install stage-runtime takes --directory (new absolute stage path)
and --package-bundle, --runtime-bundle, --trusted-package-keys and
--trusted-runtime-keys. The existing stage parent must be protected. Stage
must be disjoint from all inputs. Verify source signatures, target, manifest
binding and wheel hashes before creating a new directory; copy only the
runtime lock/signature and locked wheels using create-only private files.
Reauthenticate staged bytes and run isolated offline closure on the staged
wheelhouse. Windows retains trust-tree handles during both checks; POSIX
uses the existing signed-bundle trust contract and requires protected source
ancestors, trust stores and interpreter. No credentials, keys or source
archives are copied. Failure may leave a partial protected stage; inspect
locally instead of automatically deleting or retrying. Success explicitly
sets install_ready and activated false. A later installer must reverify
the stage before use. No virtual environment or service activation yet.


## Non-activated runtime candidate installation

remote-mcp-install install-candidate uses the same explicit paths as
stage-runtime and a new destination under a protected parent. It reauthenticates
the runtime and resolves closure before writing. A fresh copied CPython venv
without bundled pip excludes system site packages. The trusted existing pip
installs explicit local wheel URIs with require-hashes, no dependencies, no
index and no compilation; the report and installed distribution metadata must
exactly match the lock. The new interpreter is not launched after installation.
The operation retains Windows input handles, and uses the existing POSIX
operator trust contract. Generated venv files, interpreter provenance, scratch
and ancestor ACL/ownership and installed file integrity still require native
qualification before activation. No service, credential, active pointer,
rollback or automatic cleanup is modified. A candidate success explicitly
reports activation_ready=false and install_ready=false.

## Read-only candidate integrity audit

Use audit-candidate with the same explicit paths and installed candidate
as --directory. It reauthenticates signed inputs, inventories the candidate
without executing it, checks POSIX owner and mode or conservative Windows
owner/DACL/handle/stream metadata, compares ordinary wheel payload bytes
with installed site-packages, rejects unexpected site files, and repeats
the inventory before returning a local SHA-256 digest. Optionally pass an
independently retained --expected-inventory-sha256 to detect later changes.
The digest includes paths, file bytes and security metadata, and is not a
signed provenance record. Generated scripts, interpreter files and pip metadata
are inventoried, not authenticated against original executable provenance.
Wheel .data relocation, unfamiliar ACLs and unexpected symlinks fail closed;
Linux venv lib64 -> lib is the sole internal symlink exception. POSIX extended
ACLs and external ancestor protection remain prerequisites. The audit does not
provide a filesystem snapshot, isolate privileged/same-user changes, or
authorize activation. Windows generated default DACLs may be rejected until
protected inheritance/provisioning is implemented. No automatic ACL changes.

New Windows candidate installations create the venv and evidence directories
with protected inheritable full-access ACEs for the exact current user, SYSTEM
and Administrators. Existing directories are not modified. The creation-time
ACL is verified before any generated file is written. POSIX subprocesses use
umask 077. The candidate auditor still rejects unexpected generated ACLs;
real Windows candidate audit qualification remains a separate gate.

POSIX venv generation can copy source script modes despite umask. New
candidates therefore tighten generated file and directory modes through
no-follow handles before and after wheel installation. Only owner bits are
retained; special bits, hardlinks, unexpected links and cross-device objects
are rejected. This is limited to the newly created private candidate and is
not a migration or a repair command for existing deployments.

## Read-only activation preflight

The activation-preflight command takes the same candidate and four explicit
signed-input paths, plus --expected-inventory-sha256, --credential, --agent-id
and --gateway-ws. Require an independently retained inventory baseline, native
credential storage outside the candidate and trust inputs, and an explicit wss
Gateway path bound to the exact Agent ID. The result includes a descriptive
binding hash, never an authorization. No inline secret, network access, service
registration, candidate execution or existing installation change occurs.
Interpreter provenance, Gateway connectivity and service registration remain
separate unverified gates; activation_ready remains false. Do not treat the
binding or the operator-supplied digest as a signed approval.

Windows-generated candidate descendants may be owned by built-in Administrators
when created by an elevated installer. That group is already trusted by the
candidate DACL policy. The exact current-user effective ACE is still required;
other owners/trustees are rejected. Candidate root, credentials and trust
input ownership requirements remain unchanged.

## Independent bootstrap checks and anonymous Gateway health

Activation preflight optionally requires both --expected-base-sha256 and
--expected-launcher-sha256, independently retained trusted executable digests.
The checker binds pyvenv.cfg home to the running trusted interpreter's base
home and verifies both executable bytes without running the candidate. This
is not full interpreter provenance: stdlib, DLLs/shared libraries, loaders,
OS trust and protected ancestors remain external gates. Never obtain the
expected hashes solely by hashing an untrusted candidate.

The separate probe-gateway-health command takes only --agent-id and
--gateway-ws and explicitly performs an HTTPS GET to the same origin's
/healthz, with TLS verification, no redirects, no proxy configuration and no
Agent token. This establishes health reachability only, not Agent login or
WebSocket authentication. CI uses an in-process ASGI Gateway and mock HTTP
responses, not an operational Gateway. Activation remains blocked.

## Disabled autostart definition preview

remote-mcp-install preview-autostart --directory ABSOLUTE_CANDIDATE
--config-directory ABSOLUTE_CONFIG_DIRECTORY returns a JSON review definition
and SHA-256 for the current native platform. The renderer uses a fixed
candidate Python invocation, separate configuration directory and no inline
credentials. Windows XML uses the current user SID, InteractiveToken and
LeastPrivilege, with both task and logon trigger disabled; macOS plist is
Disabled with RunAtLoad and KeepAlive false; the systemd user unit omits the
Install section and refuses manual start. No definition is written, registered
or activated. These are not installation-ready service definitions. The
current Agent can read ambient settings and .env; a dedicated isolated
configuration launch contract and native parser/registration qualification
are required before enabling any definition.

## Native Agent configuration check (no activation)

Disabled autostart previews now reference native_agent_launch --check-config
with a fixed agent.json in the configuration directory, not the running Agent.
The checker accepts only schema_version=1, agent_id and gateway_ws. Native
handle checks require a private regular configuration file (0600 under a 0700
POSIX parent, or protected current-user Windows DACL); the sibling agent-token
uses existing native credential validation. It rejects duplicate/unknown
fields, inline credentials and insecure Gateway addresses. The Settings
subclass reads only constructor values and defaults, never .env, ambient
COMMANDER settings, secrets directories or operator overrides. It uses hardened
mode with empty command and file-root allowlists. This is settings-source
isolation, not a full process-environment sandbox. No connection, actual Agent
loop, service registration, or activation is implemented by the entry point.

## Native autostart qualification (hosted CI only)

A dedicated opt-in hosted runner test checks Linux systemd unit syntax with
systemd-analyze verify, macOS plist syntax with plutil and a randomly named
inert LaunchAgent registered without starting it, and Windows Task Scheduler
COM parsing plus create-only registration of a randomly named disabled inert
task. The Windows and macOS registration fixtures replace the generated Agent
action with a harmless local exit command and remove only their own fixture.
These tests do not register the generated production definition, run an Agent,
configure login persistence, or establish activation readiness. Linux performs
parser verification only. No production registration engine is enabled.

The native systemd parser requires an unquoted WorkingDirectory value. The
renderer now doubles specifiers in that value and rejects ambiguous trailing
whitespace or backslashes; ExecStart retains its separate argument escaping.
The Linux fixture includes spaces and a literal percent specifier in its path.

## Bounded native Agent handshake diagnostic

An internal asynchronous diagnostic uses the isolated protected native Agent
settings and the real protocol models to authenticate over WSS, send Hello
with zero operational capabilities, reply to exactly one PingRequest, and
close. Other messages are rejected. TLS uses the packaged CA bundle and
ambient proxies are disabled. No reconnect, file or command dispatcher, CLI
activation or automatic startup is provided. Use a distinct diagnostic Agent
ID: the existing Gateway can replace a live connection for the same ID.
CI tests the connection contract with an injected WebSocket transport, not
an operational Gateway. Actual authenticated loopback E2E remains a gate.

## Native authenticated loopback E2E

The test suite runs the real Gateway with ephemeral HTTPS/WSS loopback TLS,
private native agent.json and agent-token files, unique diagnostic identity,
and test-only CA trust. It exercises wrong-token rejection, authenticated
Hello with zero operational capabilities, an actual Gateway HTTP Ping call,
disconnect cleanup and unrelated CA rejection. No production identity, token,
Gateway, service or operational command is used. The temporary test private
key is never a distribution artifact. Windows uses native protected creation;
POSIX uses a private home-relative temporary directory. Production CA trust
and persistent activation remain separate requirements.

## Local installation review evidence

prepare-review accepts the full activation-preflight inputs, both independent
bootstrap digests, and a new --state-directory. It checks the protected
agent.json identity and sibling agent-token, reruns preflight, builds the
disabled autostart preview and writes a private create-only review.json.
verify-review additionally requires --expected-review-sha256 retained
independently, recomputes the evidence from fresh checks, and verifies exact
record bytes and directory inventory. The record contains no token or key.
It does not authorize activation, prove complete interpreter provenance or
represent actual service registration. No active pointer is created and no
existing service is altered. Partial records require operator review. The
same-user/privileged concurrency and protected ancestor limitations remain.

## Protected disabled service artifact staging

prepare-service and verify-service accept the full review inputs, independently
retained --expected-review-sha256, and --service-directory. Fresh signed
candidate/configuration checks and the existing protected review must match
before the exact native disabled definition is staged in a new private
separate directory. verify-service is read-only and rejects modified bytes
or additional files. No existing file or service is replaced. The artifact
still invokes the configuration checker only. Registration and activation
remain blocked; complete interpreter provenance and an operational Agent
launch contract are outstanding. Failed staging may leave partial files.

The signed fixture lifecycle now exercises actual candidate installation,
full audit, protected configuration/credential, review generation and staged
service definition verification in one flow on all three platforms. The
fixture uses locally generated executable hashes only for testing; it does
not constitute independent vendor provenance or an activation approval.

## Foreground Agent compatibility check

The explicit native_agent_launch --foreground-check agent.json command
requires a literal loopback WSS address and a dedicated native-ci- identity.
It uses the real Agent Hello builder and read-only system health handler,
allows exactly one Ping and one health request, and exits within a bounded
session. All other requests are rejected; no general operation dispatch,
reconnect, service registration or production startup is enabled. Native WSS
connections reject redirects and disable ambient proxy configuration. The
same TLS E2E fixture verifies both the original handshake and the foreground
check using the actual Gateway APIs. Autostart definitions still run only
--check-config. The foreground check is not activation authorization.

## Disposable service start/stop qualification

The hosted native autostart test now explicitly starts and stops a bounded
sleep fixture under the randomly named Windows Task Scheduler task and macOS
LaunchAgent. Login triggers remain disabled and the fixture is removed after
the test. Linux additionally exercises a transient systemd user unit with
no boot trigger or persistent unit file, if the runner exposes a user
manager. An unavailable user manager is explicitly skipped, not a pass.
The fixtures never run an Agent, contact a Gateway, or read credentials.
Production definitions remain disabled and validation-only.

## Read-only update and rollback planning

The internal plan_runtime_transition API compares two distinct, independently
reviewed candidates with matching device identity and credential path. It
reverifies each disabled service definition and signed runtime inventory,
reads package versions from authenticated locks, rejects overlapping candidate
or evidence directories, and enforces strictly newer updates or explicitly
older rollbacks. A deterministic descriptive digest binds both candidates.
No active pointer, live service inspection, version switch or rollback is
performed. The previous candidate is not assumed to be running. Tests cover
version ordering, direction, identity, overlap and failed evidence; actual
multi-version signed fixture qualification and transaction application remain
separate gates. Existing review record format is unchanged.

## Protected transition intent journal

The internal native_transition_journal API creates a private, create-only
intent record after fresh two-candidate plan verification and matching an
independently retained plan SHA-256. A subsequent read-only inspection
reconstructs pending, cancelled or revalidated states from exact record
bytes and protected directory inventory. A separate terminal record binds
the intent hash. Cancellation never changes a candidate; revalidation
requires fresh signed inputs. Unexpected, incomplete or modified records
require local review; no automatic deletion or service recovery. This is
an intent journal, not a durable atomic live-service switch protocol.
External retention of both plan and intent digests, trusted ancestors and
serialized local operators are prerequisites. No active pointer is written.

## Two-version signed transition fixture

The native round-trip fixtures now build distinct signed versions 1.2.3 and
1.2.4, install them side-by-side and stage independently reviewed disabled
service definitions with a shared fixture device configuration. They test
update/rollback direction, a pending intent and fresh revalidation, rejection
of a modified proposed candidate, and preservation of the previous candidate.
No actual live pointer switch, service replacement or Agent activation occurs.

## Atomic isolated selection marker

The native_runtime_selection API uses the native create-only atomic token
publication primitive for nonsecret SHA-256 markers. The intent binds the
independent plan and both inventory digests. Commit requires fresh candidate
checks and an independently retained revalidated journal terminal digest.
Before the commit marker exists the previous inventory is selected; after
publication the proposed inventory is selected. Reconciliation is read-only
and rejects unknown/partial records. Tests inject exceptions immediately
before and after publication and exercise the marker in the signed two-version
fixture. This is a per-transition selection record, not a global active
pointer, power-loss durability guarantee, running service switch or automatic
rollback. Same-user concurrency and protected ancestor limitations remain.

## Reviewed runtime selection resolution

The read-only resolve_reviewed_selection API rechecks both signed candidates,
the independent plan and terminal journal digest, and the protected selection
markers before returning the selected canonical interpreter and configuration
paths. It does not authorize execution or change live state. The two-version
fixture uses this API to execute only the locally built inert test package
under the selected candidate's own Python, with a fixed isolated probe and
bytecode writes disabled. It verifies installed version, module location,
virtual environment prefix and unchanged signed inventory before and after
commit. A changed proposed candidate must prevent further resolution.
The actual distribution, operational launch and service switch remain outside
the fixture's scope.

## Real package qualification on hosted CI

The explicit COMMANDER_CI_REAL_RUNTIME fixture builds the checked-out commit
using the reproducible package builder, acquires actual binary dependencies
from the public package index, and signs the resulting package and runtime
lock using ephemeral test keys. Windows inputs are published with protected
native ACLs. The candidate installer then verifies the signed closure using
its existing offline-only path. The fixture audits the installed payload,
imports the real Agent and Gateway from the candidate's own interpreter,
runs the protected configuration checker, and repeats the inventory audit.
No real service, Gateway session, operational command or release key is used.
Unsupported wheel installation layouts, incompatible dependencies or unsafe
generated files must fail the gate rather than be ignored. CI acquisition
is not a production Windows runtime signing command.

## Installed application loopback TLS qualification

The real runtime fixture now runs a fixed test orchestration script under
the candidate's own Python, using the installed Gateway and foreground Agent
modules, a temporary loopback TLS certificate, disposable identity and
credentials. It verifies control-token rejection, authenticated Ping,
read-only health, negotiated protocol, disconnect and shutdown, followed by
the original inventory baseline audit. The installed Gateway orchestrator starts the installed read-only Agent
in a separate Python child process and checks the distinct process ID,
exit code and connection cleanup. The fixture kills only its own child
on failure; no production service or general remote dispatch is enabled.
A port allocation race fails the fixture rather than selecting a different
endpoint. Offline resolver mismatches now include a fixed failure-stage
code without exposing report contents, URLs, credentials or local paths.

The Windows real runtime test exposed an archive SHA-256 discrepancy.
The package and signature byte readers now explicitly request binary
descriptor mode on Windows; artifact hashing also rejects a byte count
different from the recorded file size. Signature writers use binary mode.
The hosted fixture independently compares every wheel's raw-byte SHA-256
and size to its lock entry before signing. A cross-platform regression
contains CRLF, Ctrl-Z, NUL and arbitrary binary bytes. The experimental
hash-fragment HTML index is removed; dependency discovery is again rooted
at the application wheel in the authenticated local wheelhouse. All
report hashes remain mandatory and exact, and actual installation still
uses --require-hashes. Native CI must qualify the proposed fix.
