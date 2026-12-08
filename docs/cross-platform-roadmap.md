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

### Windows process lifecycle — isolated Job Object primitive

The native job owner uses an unnamed, non-inheritable handle and
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. The Windows CI fixture starts a local
parent that cannot create its descendant before job assignment, then verifies
both terminate after the job closes. No remote execution path uses the
post-launch assignment helper.

Before expanding remote command profiles, implement creation-time association
using `STARTUPINFOEXW` and `PROC_THREAD_ATTRIBUTE_JOB_LIST` (Windows 10 /
Server 2016 or newer), or a verified equivalent that cannot run user code
before containment. Test nested-job restrictions, failed creation, handle
cleanup, pipe draining, cancellation, normal exit and disconnect. Fail closed
when association fails; never silently fall back to uncontained execution.
The existing restricted Windows command engine is unchanged by this slice.

References: https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects
and https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute.

### Creation-time Job association (isolated launcher)

The native launcher now constructs a `STARTUPINFOEXW` attribute list and passes
`PROC_THREAD_ATTRIBUTE_JOB_LIST` to `CreateProcessW`. It supplies an absolute
EXE path, a minimal explicit Unicode environment, no inherited handles, and no
shell or uncontained fallback. It owns the returned process handle separately
from the kill-on-close job and uses bounded waits. Native tests exercise normal
exit, immediate descendant creation without an assignment gate, and invalid or
closed inputs. This is still an internal primitive: the existing MCP command
engine does not call it, and stdin/stdout/stderr, cancellation and disconnect
integration are not implemented by this slice. Do not expand remote command
profiles until these gates pass.

### Native standard streams (isolated pipe owner)

The Windows launcher optionally supplies exactly three child standard handles
using `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` and `STARTF_USESTDHANDLES`, while
retaining the creation-time job attribute. The parent owns separate unbuffered
binary streams and closes its copies of child handles immediately after launch.
Tests exercise binary stdin round-trip, separate stderr, concurrent large output,
EOF after closing the job, and pipe cleanup after failed process creation.

This blocking primitive is not connected to remote requests. Its caller must
close the job before abandoning blocked I/O. The remaining gates include a
bounded asynchronous reader/writer adapter, cancellation and timeout integration,
and review of temporary inheritable handles against concurrent process creation
elsewhere in the Agent. Existing restricted command profiles are unchanged.

### Async native one-shot capture (isolated adapter)

`windows_job_async.py` polls both output pipes using `PeekNamedPipe` and reads
only available bytes with one reader per channel. It drains excess output while
retaining a bounded prefix, closes stdin for one-shot capture, and closes the
job on normal exit, timeout, exception or coroutine cancellation. A bounded
post-exit drain detects incomplete cleanup instead of waiting forever for EOF.
The Windows tests cover large output, timeout, and cancellation of a parent
and descendant. The capture buffer also has a platform-independent unit test.

This is not a full interactive session or remote streaming adapter: process
creation is synchronous, input streaming is not yet implemented, and MCP
command dispatch still uses the existing restricted engine. Validate actual
Windows CI and concurrent handle inheritance before connecting this path.

### One-shot command dispatch integration

The existing `execute_argv` Windows branch now invokes the Job capture adapter
only after generic policy, native profile and configured allowlist checks.
There is no uncontained subprocess fallback. The existing dispatcher owns the
coroutine and cancels it during disconnect cleanup. Tests verify the response
contract, rejection paths, cancellation propagation and real concurrent native
hostname/whoami requests. Linux/macOS execution and command sessions are not
changed by this slice. The Windows session path still uses the older restricted
launcher and does not yet provide Job lifecycle guarantees. Handle inheritance
review across other process launchers and real gateway/device integration remain
release gates; arbitrary commands, PowerShell and custom environments remain
unsupported on Windows. This is a development branch, not a release.

### Restricted command session integration

Windows sessions now create a Job-owned native process before returning the
initial session snapshot. The shared capture loop updates bounded output and
line-wait events incrementally, retains the existing session IDs and terminal
states, and closes the job on normal exit, timeout and disconnect cancellation.
The Windows stdin and session-signal capabilities are intentionally disabled
and requests fail closed: these read-only command profiles do not require
interactive input, and POSIX signals have no equivalent contract here. Session
cancellation remains available. Native tests cover actual hostname execution,
output retrieval, disconnected session cancellation and capability reporting.
Interactive input, shell profiles, cross-launcher handle inheritance and actual
remote device end-to-end tests remain future gates. No new permissions granted.

### Agent subprocess handle inheritance review

The existing Agent standard-library subprocess launch sites now explicitly set
`close_fds=True`, including Git, systemd, diagnostics, document and PDF helpers,
POSIX commands and PTY. The native Windows launcher retains its explicit
standard-handle attribute list and serialized inheritable-handle window.
A source-level regression test checks direct subprocess call sites and a native
fixture interleaves an unrelated subprocess launch during pipe creation, checking
that its continued lifetime does not prevent Job output EOF. This is limited to
reviewed Agent launch paths; it does not prove that third-party native libraries
or future alternate launch APIs cannot inherit handles. No new executable
profiles, permissions, PowerShell support or deployment changes are included.

### Opt-in fixed Windows PowerShell queries

The reserved logical profile `windows-powershell` is available only in Personal
mode when explicitly configured in the operator allowlists (Gateway and Agent,
including applicable per-agent policy). It is not a default executable and is
not resolved on POSIX. It maps exactly one query selector, `engine-version` or
`os-bitness`, to a fixed internal script. No caller script, PowerShell flags,
encoded command, arbitrary input, working directory or environment is accepted.
The built-in system PowerShell executable is resolved by its fixed absolute path,
not PATH, and invoked via the existing Job-owned engine with no profile loading
and non-interactive mode. This is not an unrestricted shell or pwsh support.
Tests exercise policy, injection-shaped rejection, fixed argument translation,
and actual Windows one-shot and session results. Explicit configuration and
release gates are still required; no production configuration is changed.

### Isolated native stdin writer

An opt-in internal Job session now keeps its stdin open and enables
`PIPE_NOWAIT` using `SetNamedPipeHandleState` on the existing anonymous write
handle. The writer polls bounded `WriteFile` chunks, serializes requests,
returns the exact accepted byte count on backpressure timeout or closure, and
rejects oversize input. It fails if nonblocking mode cannot be enabled, never
falling back to a blocking write. Cancellation terminates the owning Job.
This is a polling compatibility-mode prototype, not overlapped Windows I/O.
Microsoft recommends overlapped I/O for general asynchronous named pipes.
Tests exercise binary round-trip, EOF, backpressure, event-loop responsiveness
and default stdin denial. Remote session input and capabilities remain disabled;
no remote profiles opt into the writer. Native CI verification is required.
Reference: https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-setnamedpipehandlestate

### Opt-in remote stdin session profile

The separate logical profile `windows-stdin-echo` is explicitly opt-in in Personal
mode and accepts no argv or caller script. It resolves to the trusted system
PowerShell executable and a fixed text echo loop, not a command interpreter for
stdin. The one-shot endpoint rejects it. The existing session input and close
methods expose the native writer only for this profile; other Windows sessions
still reject input. The capability is advertised only when this profile is
configured and resolvable. Each write is bounded to 16 KiB and one second,
reports accepted bytes even on partial failure, and uses the existing audit and
session protocol. A client must not blindly retry an entire partial write.
Native integration tests cover opt-in capability, Unicode text, literal command
text, EOF, and denial on other sessions. This is a limited integration test
profile, not a general shell, development tool or production release.

### Operator-pinned development tool version profiles

Personal mode must explicitly allow the logical profile on Gateway and Agent.
The Agent additionally receives local `COMMANDER_WINDOWS_TOOL_REGISTRY_JSON` with
entries of the form `{"windows-python-version":{"path":"C:/Python/python.exe",
"sha256":"<64 hexadecimal digits>"}}`. Supported logical profiles are
`windows-python-version`, `windows-git-version`, `windows-node-version`, and
`windows-docker-version`. Each maps to fixed version arguments only; Python
uses isolated mode and skips site initialization. Caller paths, arbitrary argv,
stdin, cwd and environment overrides are not supported. No PATH discovery.
Resolution rejects malformed entries, non-local/non-fixed drive paths, ADS,
reparse points, wrong executable names and digest mismatches, and caps binary
hashing at 256 MiB. Execution-time verification is moved off the event loop.
This is not an atomic image pin: operator-controlled installation directories,
DLLs/dependencies, ACLs and protection against replacement between verification
and launch remain required. Tests cover profile policy and a real Windows
Python version query. Git/Node/Docker binaries are not validated on a real
user device in this slice. No production configuration or permissions changed.

### Windows filesystem path preflight

The isolated `windows_paths.py` module accepts explicit local drive paths and
rejects drive-relative, UNC, device namespace, ADS, traversal, reserved DOS names,
trailing dots/spaces, control characters and ambiguous separators. Existing path
preflight checks fixed drives, each ancestor for reparse points and canonical
paths. Workspace validation uses exact canonical component comparisons and rejects
volume-wide roots. The development tool registration parser shares the lexical
validator. Tests cover lexical rules on all OSes and native directory boundaries.
This is intentionally not yet wired to remote filesystem APIs or command cwd.
Path checks cannot prevent a concurrent rename, reparse-point replacement or
hardlink access by themselves. Handle-relative operations, file identity checks,
Windows ACLs and separate conformance tests for read/write/recursive operations
remain required before claiming native filesystem support.

### Isolated Windows handle-verified read

The native read prototype opens an existing root directory and file with
`CreateFileW`, rejects reparse handles and non-disk objects, validates the
normalized handle paths, volume and file identity, and rejects files with more
than one hardlink. It reads at most 1 MiB from the verified file handle itself,
without reopening the path, and checks identity and paths again before returning.
The file handle denies write/delete sharing. Native tests cover bounded reads,
Unicode filenames, empty files, out-of-scope files, hardlinks and symlinks.
This does not establish race-free directory traversal or ACL confinement:
ancestor replacement, privileged local actors, mapped writes and filesystem
specific identity semantics remain separate gates. Root directories must be
operator-protected. No remote filesystem endpoint, mutation or command cwd
is enabled by this slice.
References: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew and https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew.

### Opt-in verified text file read integration

Windows single-file and multi-file text read use the same verified handle to
read a bounded snapshot (maximum 1 MiB), hash it, and return byte-offset UTF-8
pages using the existing request and result models. No path reopen for hashing.
The Agent must explicitly configure COMMANDER_WINDOWS_VERIFIED_READ_ENABLED=true
and protected allowed roots. The native capability set advertises only file.read
and file.read_many for configured Windows roots; other filesystem capabilities
are not advertised until separately implemented and verified. The Agent also refuses unverified filesystem requests at dispatch (WebSocket
policy close if such a request reaches it). The Gateway capability checks and
configured roots remain necessary. This is
not a general Windows filesystem sandbox. No writes or mutations are enabled.

### Opt-in nonrecursive Windows directory discovery

With the existing verified-read opt-in, Windows now advertises
`filesystem.discovery` and accepts root listing, single-directory listing and
file metadata requests. Native directory enumeration uses
`GetFileInformationByHandleEx(FileFullDirectoryInfo)` on a verified directory
handle. It bounds inspected entries, validates record offsets, skips reparse
entries, and does not recurse. Metadata checks normalized paths and identities;
POSIX mode bits are not synthesized for Windows ACLs. The dispatch guard still
blocks unverified recursive search, binary transfer and mutations. The configured
root must be protected against untrusted changes; this is not a complete
filesystem sandbox. Directory records are metadata only and do not authorize
subsequent reads. Tests include malformed record parsing and native integration.

### Opt-in bounded Windows directory trees

The verified-read opt-in now enables filesystem.tree_list and the existing
DirectoryTree request. Each visited directory is independently verified through
the native metadata handle reader; reparse entries are skipped, and descendants
are scoped to the requested tree root. Depth is at most 5, results 2000,
per-directory inspected entries 200 (plus one truncation probe), total inspected
entries 10000, directory visits 256, with a cooperative 10-second deadline checked
between operations (not a hard Windows syscall deadline). Hidden attributes and
dot-prefixed names are filtered when requested. Child failures return partial
results marked truncated; root failures reject. Directory paths can still be
changed between visits; protected roots are required, and this is not an atomic
snapshot or a complete confinement guarantee. Search, binary transfer, mutation
and command cwd remain disabled. No deployment changes.

### Opt-in bounded Windows one-shot search

The verified-read opt-in now enables filesystem.search and FileSearchRequest.
Filename matching uses verified directory records followed by handle metadata
verification; content matching uses the verified file snapshot, UTF-8 decoding,
and literal line matching. Case and glob options are supported. Reparse points
and multiply linked files are not searched. The same tree limits apply (depth 5,
2000 returned entries, 256 directory visits), plus 1 MiB per file, 16 MiB total
read allowance, 200 matches, 300-character previews and a cooperative 10-second
deadline. Failed content reads charge their reserved allowance. Binary and
invalid UTF-8 content is skipped; inaccessible or oversized candidates and
exhausted bounds mark results truncated. This is not an exhaustive index or
atomic snapshot; protected roots remain necessary. Persistent search sessions
and filesystem mutations remain disabled. No deployment or permission change.

### Opt-in Windows stateful search sessions

The existing search-session API now retains native search result snapshots
(up to 2000 matches per session, 20 retained sessions by default), supports
cursor and explicit-offset pages, listing completed sessions and stopping them.
Windows starts reserve IDs before scanning and allow at most two pending starts.
Stop and disconnect cancellation signal a cooperative worker event; cancelled
starts cannot publish results. The same tree and 16 MiB read budgets apply,
with a shared deadline; an in-flight Windows syscall is not forcibly cancelled.
One-shot search remains capped at 200 matches. Sessions are connection-local,
not durable disk indexes; later pages may describe files that have changed.
No production configuration changes. Native tests verify over-200 pagination;
portable tests verify cancellation, duplicate IDs and no late publication.

### Opt-in Windows binary reads and snapshot downloads

The verified-read opt-in adds file.binary_read and file.transfer_download.
Small binary reads preserve the existing 1 MiB file / 256 KiB page protocol,
with SHA-256 computed from the same validated handle snapshot. Downloads capture
an immutable, verified in-memory snapshot at start (up to 16 MiB per file and
64 MiB total retained per connection, also respecting the configured transfer
limit). Later chunk requests return that snapshot, even if the source changes;
this intentionally differs from the legacy live-file download behavior. Pages
are at most 256 KiB. Existing expiry, status and close semantics apply. Windows
upload start remains denied and the dispatch guard blocks write requests.
Larger streaming downloads require a separate native handle lifecycle design.
The same protected-root and non-atomic traversal limitations remain. No release
or configuration changes. Tests cover byte integrity, source replacement after
capture, chunking, close, scope, hardlinks and oversized files.

### Windows hybrid streaming downloads

Verified downloads retain the small snapshot path (up to 16 MiB, 64 MiB retained
budget). Larger files or exhausted snapshot budgets use a live verified native
handle, bounded by the configured transfer maximum (default 256 MiB, protocol
maximum 1 GiB). Start computes a full SHA-256 and 256 KiB block hashes with
bounded working memory and a cooperative 90-second hashing deadline. Each page
checks the original handle identity and path before and after reading, verifies
all touched block hashes, and invalidates the session on failure. Live handles
deny write/delete sharing and close on expiry, explicit close and disconnect.
The owner serializes access and waits for an in-flight worker on cancellation;
this is not a hard syscall timeout. Unlike small snapshots, streaming may hold
source files open and fail if metadata changes. No upload capability is added.
Protected roots and the existing traversal limitations remain applicable.

### Isolated native Windows create-only upload prototype

The local prototype stages an exclusive CREATE_NEW file under a verified
existing parent, holds non-delete-sharing directory handles from the allowed
root to that parent, checks the staging identity and size, and accepts bounded
sequential 256 KiB chunks with exact replay verification. Finish flushes and
hashes the actual staging bytes before a handle-based FileRenameInfo operation
with ReplaceIfExists false. No existing file is overwritten. Abort and failure
cleanup use the exclusively owned file handle, not a caller path. Maximum size
is 16 MiB for this initial prototype. No Gateway, MCP, capability or Agent
upload permission is changed. Existing upload endpoints use authentication,
capability and audit checks; a separate operator-approval boundary must be
reviewed before enabling Windows mutations. Protected roots are required:
absolute staging creation and rename are not proven race-free against hostile
ancestor replacement, and a process crash may leave unpublished staging files.
Tests cover success, replay, invalid offsets, late target collision, hash
mismatch, cleanup, scope and reparse parents.
References: https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info and https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle.

### Experimental approved Windows remote create-only upload

The isolated native uploader is integrated into the existing transfer manager,
with a distinct approval-required capability and opt-in
COMMANDER_WINDOWS_APPROVED_UPLOAD_ENABLED (default false). Verified-read and
personal mode must also be enabled. Gateway binds a one-use operator grant to
agent, exact requested path, size and SHA-256, consumes it before dispatch, and
never sends the grant secret to Agent. The approved start marker is trusted
only from the authenticated Gateway. The same staged content must pass final
hash verification; overwrites are denied. Legacy upload capability is not
advertised on Windows. Tests cover rejection, binding, replay, stage lifecycle
and capability separation. Protected roots remain required and crash cleanup,
stronger ancestor confinement and real-device validation remain pending.

### Non-destructive Windows replacement preparation

The local replacement preparation prototype requires the original SHA-256,
verifies it from a bounded native handle and keeps that handle open without
write/delete sharing while staging a candidate with the existing create-only
upload engine. Original and candidate are each bounded at 16 MiB. Finish
publishes a separately named candidate, records original identity and both
hashes, and leaves the original untouched. No overwrite, delete, or remote
replacement capability is added. The original handle's directory metadata
comparison can opt out of timestamp/size changes caused by local staging,
while preserving directory volume, file index, attributes and normalized path
checks. The original file identity remains fully checked.

A successful candidate does not authorize later replacement: atomic compare
and replace, security descriptor/ACL and alternate-stream preservation,
recovery, final approval and crash consistency remain separate gates. A
candidate can remain if a post-publication check fails or the process exits.
Protected roots remain required. Tests exercise original pinning, stale hash,
candidate integrity, cancellation and hardlink denial.

### Windows recovery-copy and security metadata preflight

Local replacement preparation now rejects named data streams and checks exact
owner/group/DACL SDDL equality of the staging handle before accepting candidate
content. The new recovery module creates a separate verified copy of original
data (16 MiB maximum) only when its staging security matches the original;
unsupported streams and special attributes fail closed. It records the data
digest and security descriptor digest and provides read-only verification of
backup and original state. No SACL or full metadata preservation is claimed.
Microsoft ReplaceFileW preserves selected metadata and can create backups,
but is path-based and does not provide an atomic expected-file-hash comparison.
A remote replacement/restore remains disabled. The backup is not a durable
journal or authorization to restore. Protected roots and operator-controlled
retention remain required. Tests exercise the stream parser, actual recovery
copy integrity, ACL mismatch rejection and NTFS named streams.
Reference: https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew.

### Local durable Windows recovery preparation journal

An operator-owned SQLite database records transaction intent before the separate
backup and candidate are published. Transaction IDs determine both artifact
names. FULL synchronous SQLite commits and compare-state transitions record
planned, backup_ready and prepared phases; aborted/review_required are explicit
operator bookkeeping states, not automatic recovery. Reopened journals can
inspect original identity, content and owner/group/DACL digests, and detect
missing or changed artifacts. A failure leaves the last committed phase and
does not automatically modify the original. A prepared record is only ready
for operator review, not authorized for overwrite. The database must reside in
an operator-protected local directory; durability depends on storage and OS.
Intermediate randomly named upload staging files may remain after a crash.
The tests simulate interruption after backup and reopen the journal; actual
power-loss behavior, atomic replacement, SACL preservation and remote restore
remain unverified. No Gateway or MCP permissions are changed.

### Experimental local Windows replacement commit

The local-only commit prototype checks a prepared journal transaction, original
identity and hashes, security metadata, both prepared artifacts and absence of
the native backup. It pins directory handles, commits replace_started using
compare-state transition, rechecks artifacts and calls ReplaceFileW with a
separate native backup and flags zero. No ignored ACL failures, fallback or
automatic retry/restore. Successful return requires verified new content and
both original backups, followed by replaced journal state. Failure records
review_required or leaves replace_started if the journal is unavailable;
read-only inspection classifies partial failures. The caller must externally
quiesce and protect the workspace, explicitly asserting exclusive maintenance.
This is not an enforced lock or atomic compare-and-swap; the path-based API
has a check/use gap. No remote dispatch, capability, approval or deployment
change. Only ordinary file attributes are accepted; complete metadata,
power-loss durability, SACL and automatic recovery remain unverified.
Native tests cover real local replacement, stale original and simulated
partial failure. Microsoft reference: https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew.

### Local create-only Windows restoration

A reviewed replacement failure may be restored locally only when the original
name is missing. The restore engine reads the pre-replacement backup through a
verified pinned handle, checks its data hash, owner/group/DACL and default
stream, records restore_started before staging, and publishes using the
existing create-only native uploader. A late target collision cannot be
overwritten. The backup and replacement artifacts are retained. Success
records restored; failure records restore_review_required (or leaves the
in-progress state if journaling fails). No automatic retry, fallback to native
backup, existing-file rollback, or remote capability is added. The external
exclusive maintenance precondition and protected directory requirement remain;
restored data has a new file identity and not all metadata is preserved.
Tests cover successful restoration, existing/late targets, corrupt backup and
explicit maintenance requirement.

### Replacement postcondition regression investigation

Windows CI observed original=changed, recovery=original, candidate=missing,
native_backup=original after the native replacement returned successfully.
The exact reason has not yet been established. Diagnostic reinspection now
distinguishes security descriptor, unexpected attributes, data hash and size
mismatches without exposing file contents or security descriptors in runtime
errors. The synthetic CI fixture additionally captures before/after SDDL and
attributes for diagnosis. The success postcondition remains unchanged; a
security descriptor mismatch continues to fail closed. Remote replacement
remains disabled.

### ReplaceFileW DACL merge regression: handle-based create-only rename pair

CI confirmed that ReplaceFileW produced correct replacement bytes and ordinary
attributes, but converted inherited access entries into additional explicit
entries and changed DACL control flags. That changes inheritance behavior,
so duplicate ACEs are not ignored and exact SDDL checks are not relaxed.

The local experiment now uses two same-directory FileRenameInfo operations
with ReplaceIfExists false on verified read/delete source handles. First the
original file object moves to the native backup name; then the candidate
moves into the now-vacant original name. Source identity, single-link scope,
data hashes, default stream and exact security descriptor are checked before
renaming. There is no fallback to ReplaceFileW and no overwriting of a late
arrival. Both backups remain. The pair is deliberately NOT atomic: the
original name can be temporarily absent or a crash can leave only the first
rename complete. The existing journal and manual create-only restoration
cover inspection of that state. External exclusive maintenance and protected
roots are still prerequisites; full metadata preservation is not claimed.
Remote replacement stays disabled. Tests assert original backup file identity
and reject a late arrival between the two actual native renames.
Reference: https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info.

### Abrupt process interruption and operator review

Local recovery inspection distinguishes an absent original with a verified
backup, a seemingly completed replacement, a preserved original, and other
uncertain states. An operator may acknowledge a stopped worker in an
externally quiesced workspace; only the journal advances from an in-progress
state to its review-required state. No file mutation, replay, automatic
success classification or restoration occurs during acknowledgment. A
separate create-only restore remains available for a missing original after
replacement review. Native subprocess tests terminate using os._exit after
the first or second actual rename, reopen SQLite, inspect artifacts and
exercise the explicit review/restore boundary. This tests abrupt process exit,
not a machine power failure. Remote overwrite remains disabled.

### Isolated remote replacement preparation contract

A strict bounded prepare proposal carries the original path, expected old hash,
new hash, declared size and base64 data (initial limit 256 KiB). The distinct
file.replacement.prepare approval target binds both hashes, path and size to
the existing agent-specific single-use approval store. No commit or overwrite
field is accepted. The isolated native preparation handler defaults to denial,
validates approved content before filesystem access, confines the target to
configured roots, and returns only the prepared transaction ID. It does not
call any commit or restore function. No Gateway endpoint, MCP tool, Agent
dispatch registration, settings switch or capability advertisement is added
in this phase. Operator approval issuance validation recognizes the distinct
target format, but no remotely callable consumer exists yet. The local
journal must be operator-controlled. Tests cover strict protocol, one-use
binding, default denial, dispatch denial and Windows original preservation.

### Experimental remote prepare integration

The bounded prepare contract now has a Gateway endpoint and MCP tool. The
Gateway checks the separate capability, validates data before consuming the
one-use grant, audits consumption before dispatch, strips approval secrets,
and handles uncertain timeouts without retry. Agent requires personal mode,
verified read, COMMANDER_WINDOWS_REPLACEMENT_PREPARE_ENABLED=true and an
existing local COMMANDER_WINDOWS_RECOVERY_JOURNAL_PATH outside exported roots.
The operator must provision and protect that journal and its parent directory.
No remotely writable config or automatic journal provisioning is exposed.
The original remains unchanged; only backup/candidate preparation is
authorized. Commit and restore requests remain denied, including on POSIX.
A timed-out or disconnected request may still finish preparation; inspect
the local journal. Protected roots, quotas and artifact retention remain
operator responsibilities. No production settings have been changed.

### Remote replacement transaction status

The read-only get_file_replacement_status MCP tool and Gateway GET endpoint
require a connected device with file.replacement.status capability and a
specific 32-character transaction ID. The Agent checks the record against
currently exported roots, then inspects original, backup, candidate and
native backup through verified reads. It reports recorded state, artifact
classifications, original identity match, expected digests and candidate size.
No raw paths, ACLs, content, journal transitions, or file writes are returned
or executed. The status is a snapshot, not an atomic multi-file inspection
or approval; ready_for_review does not authorize replacement. Unknown or
out-of-scope records fail closed. Commit and restore remain unavailable
remotely. Tests exercise capability separation, transaction matching, strict
request shape, changed candidates and revoked roots.

### Isolated commit intent and local review boundary

A domain-separated commit binding hashes transaction ID, root, original path,
old and new digests, candidate size, security digest and original volume/file
index. Ready status includes the binding, not permission to execute. The
separate file.replacement.commit approval target is recognized by approval
issuance validation. An isolated intent store persists a single approved
binding for up to 300 seconds; SQLite compare-state claim prevents reuse.
The local-only reviewed entry point requires explicit binding confirmation and
external exclusive maintenance, rechecks artifacts, consumes the intent and
passes the expected record to the existing local commit engine. No intent
can be overwritten or automatically rearmed. No remote intent consumer,
dispatch, capability, Gateway endpoint or MCP commit tool is registered.
This is not an enforced OS-wide lock or remote execution authorization;
the existing trusted local maintenance API remains available independently.
Time expiration uses the local wall clock, and the journal requires operator
protection. Tests cover immutable bindings, durable single use, expiration,
separate grants, remote dispatch denial and native local commit.

### Remote commit intent recording (not execution)

The optional file.replacement.commit_intent capability requires the existing
prepare configuration plus COMMANDER_WINDOWS_COMMIT_INTENT_ENABLED=true.
Gateway consumes the distinct agent-bound commit approval and writes the
required audit event before sending a marker without credentials. The Agent
rechecks current roots, artifact state and binding before recording the
single-use intent. MCP request_file_replacement_commit_intent returns only
recording status, binding and expiration. No dispatch path calls
execute_reviewed_commit or commit_local_replacement. Actual execution still
requires a trusted local operator and external maintenance isolation.
Timeout is an uncertain recording outcome, never a reason to retry
automatically. Tests cover opt-in, replay denial and original preservation.

### Local Windows recovery operator console

Run python -m remote_mcp_commander.windows_recovery_cli list (or inspect,
commit, acknowledge, restore followed by a transaction ID). The console uses
the same local settings and existing protected journal, checks current
exported roots, and displays the target, bound hashes, artifact states and
intent expiration/claim state. Commit requires a fresh intent and matching
prepared artifacts. Acknowledge only records review of an in-progress
operation. Restore remains create-only. Mutating operations require an
interactive terminal and an exact action/transaction confirmation; there is
no --yes override. Stop the Agent and competing writers first. TTY checks
do not prove physical presence or enforce exclusive maintenance. Operator
account and workspace ACLs are the security boundary. This module is not
registered as an MCP tool, command profile, or remote dispatch handler.
List/inspect do not modify artifacts or transition records, although opening
the journal/store may initialize schema tables. List is a bounded scan,
not complete pagination. Tests cover interactive refusal, explicit review,
approved commit and missing-original restoration.

### Verified Windows single-file copy primitive

The local copy engine uses one pinned, single-link source handle and the
existing create-only native uploader. Source SHA-256 is mandatory, input is
bounded to 16 MiB, and both paths must be in the same protected configured
root. It refuses reserved internal staging/recovery names, named streams,
special attributes and owner/group/DACL differences before copying data.
The staged content is hash-verified and publication never overwrites an
existing destination, including a late arrival. Source remains unchanged.
This is a data copy, not a complete metadata clone (timestamps and SACL
are not preserved). Cross-root copy, recursive directories, move, delete,
remote approval/dispatch and real device deployment are not included.
Native tests cover Unicode, binary and empty content, stale hash, existing
and late destinations, root confinement and ACL mismatch.

### Verified same-directory Windows move

The initial move primitive uses a single verified read/delete source handle
and FileRenameInfo without ReplaceIfExists. It pins the configured root
through the source parent, checks the original digest, identity, single-link
scope, default stream and ordinary attributes, then verifies the same file
identity and owner/group/DACL at the new name. Existing or late destinations
are never overwritten; no copy/delete fallback is used. The initial scope is
same-directory only, avoiding cross-directory inheritance changes, and the
16 MiB source verification limit is retained. External exclusive maintenance
and protected roots are required. A failure after rename may mean the move
already happened; no automatic rollback or retry is attempted. No remote
dispatch or permanent deletion is enabled. Tests exercise Unicode/binary
files, identity and ACL preservation, stale hashes, outside roots, hardlinks
and late destination collisions. The preceding binary copy fixture now uses
short explicit pytest IDs to avoid the Windows environment-variable limit
without reducing the tested data size.

### Restricted cross-directory Windows move

The existing local move primitive now accepts allow_cross_directory=True.
The default still permits only same-directory rename. Both parent paths
must lie inside the same protected root, on the same volume, at equal
root-relative depth. All directory handles on both branches are pinned;
corresponding owner/group/DACL descriptors must match exactly before the
rename and each descriptor is checked again before and after it. Directory
handles request READ_CONTROL only for cross-directory operation. Source
identity, stream, digest, attributes and security checks remain unchanged.
The destination must not exist, including at the native rename instant.
This intentionally narrow policy is not an effective-access equivalence
proof (SACL, privileges and external changes are not covered); a protected,
externally quiesced workspace remains required. If postconditions fail
after rename, the result is uncertain and there is no automatic rollback.
No remote dispatch, cross-root or cross-volume operation is introduced.
Native tests cover real same-depth sibling rename, simulated descriptor
mismatch, outside roots, depth mismatch and late target collision.

### Reversible logical deletion (local quarantine prototype)

A dedicated SQLite table records original name, random quarantine ID,
root, original hash, security digest, file identity and size before
renaming the same file object to a reserved .remote-mcp-quarantine name
in the same directory. The ordinary public move/copy validators still
reject internal names. An internal rename helper checks the journaled
identity and security on the actual read/delete handle before mutation.
Restore requires a confirmed quarantined state, a verified preserved
file and vacant original name, and uses the same no-replace rename.
Both operations record intent and verify the outcome before advancing
the state. Errors preserve artifacts and mark review_required; abrupt
termination can leave an in-progress state for read-only inspection.
No automatic retry, reconciliation, purge, remote capability or CLI
is provided. This is logical removal of the original name, NOT security
isolation: bytes remain in the same directory, accessible subject to
existing ACLs. Other read tools may still discover or read them.
The existing 16 MiB limit, protected workspace and external exclusive
maintenance precondition remain. Tests cover durable CAS, identity
preservation, stale hashes, reserved names, restoration conflict and
uncertain post-rename failure.

### Interrupted quarantine review and local CLI

Read-only inspection classifies both names. An operator may explicitly
reconcile an interrupted record to quarantined, restored (only from
restore_started), or original_preserved, if exactly one name contains the
journaled file identity, digest and security and the other is absent.
Ambiguous evidence is refused. The confirmed observation and target are
rechecked before a compare-state journal update; reconciliation itself
does not rename any file. External exclusive maintenance is required.
The local recovery module adds quarantine-list, quarantine-inspect,
quarantine-reconcile and quarantine-restore. Mutations require interactive
confirmation; the reconciliation challenge names the selected state.
Initial quarantine creation remains a local Python primitive, not a CLI
or remote operation. Tests terminate a real child immediately before and
after the rename for both quarantine and restoration, and check reopening,
manual reconciliation and late conflict refusal. This tests process exit,
not machine power loss. No purge or automatic recovery is introduced.

### Local create-only Windows directory primitive

The native directory engine creates exactly one absent name beneath an
existing canonical directory in a protected configured root. It rejects
reserved internal names, volume roots, ambiguous paths and missing
parents. It pins every directory from the configured root to the parent,
checks identity, volume and owner/group/DACL, invokes CreateDirectoryW
with default inherited security, and validates the new directory handle,
identity and security digest. An existing or late target is not modified.
This does not clone the parent ACL or prove effective access equivalence.
CreateDirectoryW is path based; external exclusive maintenance and
protected directory ACLs remain required. Errors after creation may
leave a directory and must be reviewed; no automatic deletion or retry.
No remote dispatch, recursive creation, directory move or copy is added.
Tests cover Unicode names, identity, existing files/directories, outside
roots, missing parents, late collisions and uncertain completion.

### Bounded local recursive creation and tree copy

Read-only plans enumerate an existing directory prefix or a full source
manifest before any mutation. Recursive creation permits at most eight
missing levels and refuses a changed plan. Tree copy supports one absent
destination under the same protected root, at most 64 entries including
the root, depth four, 16 MiB per file and 64 MiB total. Truncated or skipped
enumeration, reserved names, overlapping trees and stale manifests are
rejected. Newly created directories must match source owner/group/DACL
before copying into them; files additionally bind the verified source
handle to the planned volume, file index, size, security digest and data
hash. No overwrite or merge. A failed batch may leave a partial tree;
no automatic removal, durable batch journal or replay is implemented.
This is a bounded data copy, not a full metadata clone or atomic snapshot.
External exclusive maintenance remains required. No remote dispatch.

### Read-only Windows directory plan interface

The Agent advertises filesystem.windows_directory_plan only on Windows with
allowed roots, personal mode, verified reads and the new explicit
windows_directory_plan_enabled setting (default false). The Gateway requires
its existing control-token boundary, personal mode and that capability.
The MCP plan_windows_directory tool supports mkdir and copy plans only.
It returns bounded counts and a versioned digest of the native plan;
neither the digest nor the request authorizes execution. No manifest
contents, security descriptors, or individual file hashes are returned.
Copy must remain in the same configured root. There is no remote mutation
request, approval bypass, automatic retry or cleanup. Protected roots are
still required; the plan is not an atomic snapshot and must be regenerated
under exclusive local maintenance before a separately authorized execution.

### Local write-ahead directory batch journal

A separate directory_batch and directory_batch_step table in the protected
operator recovery database records the native plan and its versioned digest
before execution. Each create-only step records intent before the native
call and a verified destination receipt after it returns. A failed write
to the journal stops execution; an abrupt exit leaves the last committed
phase. The bounded inspection compares each planned name against recorded
identity/security and, for files, size/content digest. A present name
without a committed receipt is explicitly unrecorded, not attributed to
the operation. Missing or changed names are reported without modifying them.
Running denotes an incomplete transaction, not proof that a process is alive.
The report is per-name evidence, not a complete directory inventory; it
does not account for unexpected children or unpublished staging artifacts.
No automatic resume, retry, deletion, rollback or remote mutation is added.
The previous local primitives remain available; the journaled entry point
requires a protected operator database and exclusive local maintenance.
Tests exercise ordered durable state transitions and real child exit before
and after a directory creation or file publication, not machine power loss.

### Local directory batch review console

The existing Windows recovery console adds batch-list, batch-inspect and
batch-acknowledge. Batch commands require personal mode, verified reads
and an existing protected journal outside exported roots, independently
of replacement preparation or remote directory-plan opt-in. Listing
filters configured roots and is a bounded scan. Inspection binds the plan,
journal steps, receipts and fresh per-name observation digests. It does
not enumerate unexpected children or unpublished staging files. Interactive
acknowledgement requires an exact transaction challenge and external
exclusive maintenance; it rechecks evidence after confirmation and
atomically stores a review receipt and closes an incomplete batch as
review_acknowledged. It does not certify success or change any workspace
file. Unrecorded artifacts remain unattributed. Acknowledged batches cannot
advance through the journal, but the console cannot stop a concurrent
native call already in progress. No replay, automatic rollback, deletion,
remote dispatch or execution authorization is introduced.

### Approved directory intent and local-only journaled execution

An independent default-off windows_directory_intent_enabled setting
requires verified reads, directory planning, personal mode, allowed roots
and an existing protected recovery database. Gateway approval operation
filesystem.windows_directory.intent binds the plan digest to the target
directory-intent-sha256:<digest> using the existing admin-issued single-use
approval store and required audit. The MCP request_windows_directory_intent
tool records only an expiring (300-second) intent after regenerating the
native plan. The Agent never dispatches execution; approval secrets never
reach it. The existing local recovery CLI adds batch-intent-list,
batch-intent-inspect and batch-execute. Execution requires interactive
transaction confirmation, external exclusive maintenance, fresh matching
plan and a durable one-use claim. Intent and batch share a transaction ID.
A crash after claim before the batch journal starts leaves a consumed intent;
no automatic rearm or replay. Actual mutation remains local-only and
create-only, not a general remote write facility. Inspect the local journal
after uncertain results. Protected roots and operator ACLs remain required.

### Windows native pseudoconsole foundation

A local-only ConPTY primitive creates synchronous, non-inheritable pipes
and attaches the explicitly selected native executable using the
PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE and JOB_LIST creation attributes.
The existing minimal environment and fixed system working directory are
retained; standard handle inheritance and ConPTY are mutually exclusive.
A dedicated output thread continues draining after the bounded retention
limit, including during ClosePseudoConsole. The lifetime owner closes the
kill-on-close Job before closing the pseudoconsole. Raw output includes
VT sequences and is not yet decoded into the session protocol. The owner
can resize and wait for the process, but input writes, asynchronous session
management, policy profiles, capability advertisement and remote dispatch
are deliberately not enabled. Native subprocess tests bound the test
lifetime and cover creation, resize, output retention, cancellation and
failed startup. Older Windows versions can still block on native console
teardown; runtime deadlines and isolated lifecycle handling need further
validation before remote use. See Microsoft Learn's Creating a Pseudoconsole
session and ClosePseudoConsole API documentation.

### ConPTY standard stream isolation and bounded input

The first native Windows run exposed redirected-parent standard streams:
normal output and the large-output test failed (283 passed, 4 skipped).
ConPTY launch now explicitly sets STARTF_USESTDHANDLES with all three
standard handles NULL, still without inheritable handles or a global
SetStdHandle change. This follows the Microsoft Terminal maintainers'
explanation in microsoft/terminal issue #11276. The native regression
requires no leaked child stdout and retains the original output checks.

The local console reuses NativeInputWriter with PIPE_NOWAIT compatibility
mode, default 4096 bytes per request, maximum 16384, and 0–10 second
exclusive timeout bounds (zero rejected). Input acceptance counts bytes
written to the pipe, not application-level acknowledgement. The writer
is serialized on its owning event loop and fails closed when the pipe
cannot support nonblocking mode; no blocking fallback. Closing input
is idempotent and does not imply terminal EOF or Ctrl-C. The Job is
closed before input and HPCON, while output keeps draining. Native tests
exercise interactive input, oversize rejection, closure, and redirected
parent output isolation. No remote session or shell capability enabled.

### Local asynchronous ConPTY ownership

A bounded registry and dedicated native owner thread isolate console
creation, resize, input, wait and teardown from the caller event loop.
A single-operation mailbox rejects overlapping requests. Snapshots retain
bounded raw bytes, terminal dimensions, PID, state and exit code when
available. Session deadline or cancellation closes the Job and console
through the owner. Cancelled or timed-out input stops the session rather
than continuing an uncertain partial write. A blocked native call cannot
be forcibly interrupted by the Python wait deadline: the session remains
active and retains its registry slot until the owner exits. The registry
rejects new starts after shutdown. No remote capability or shell profile
is enabled. Tests cover slow cleanup, startup failure, timeout, cancelled
input and real Windows interactive execution. Correct the prior Ruff E501
in the native input test without dropping coverage.

### ConPTY retained UTF-8 output and PTY protocol projection

The native owner now publishes a coherent raw-byte and decoded-text
snapshot. A single incremental UTF-8 decoder consumes only new retained
bytes; incomplete code points are held until more bytes arrive or the
stream is finalized. Invalid UTF-8 and incomplete final sequences use
the existing replacement-character convention. Raw CR/LF and VT escape
sequences remain intact, not interpreted as a rendered terminal screen.
Existing PTY character offsets and LF line pagination can be used through
a local read-only projection. Starting and closing map to running in
the legacy response schema; line EOF is not asserted while cleanup
is active. Waiting uses bounded caller-side polling of coherent snapshots
and stops early on truncation, completion or available lines. These
helpers do not register an Agent handler, remote capability or shell.

### Policy-bound Windows PTY facade

Windows ConPTY remains default-off and Personal-only. Windows requires
explicit pty_allowed_executables entries from three fixed argument-free
profiles: hostname, whoami and windows-terminal-echo. The last uses a
fixed no-profile PowerShell script treating each line as data, never as
a command. The echo resolver is separate from generic execution.
Custom cwd/env, arbitrary shell invocation and arbitrary arguments are
denied. The facade requires an internal approved_start marker, which
must only come from a trusted Gateway after actual one-use approval in
future integration. It uses existing PTY response models, input
restrictions, bounded registry, paging and cancellation. No Agent
dispatch or remote capability is advertised. Process identity signalling
and finished timestamps are not yet exposed.

### Opt-in Windows PTY wire integration

The native Windows Agent uses the policy-bound Windows PTY facade and
advertises command.pty_windows_fixed alongside existing PTY capabilities
only when a fixed profile is explicitly enabled and resolvable.
Command discovery reports available fixed profiles. The Gateway reuses
existing PTY endpoints and MCP tools, but Windows starts additionally
require Gateway opt-in, personal mode, an explicit per-Agent policy
and a consumed pty.start approval even when POSIX personal approval
bypass is configured. The missing pty.start approval schema entry is
restored. Only the trusted Gateway sets approved_start after required
audit. Legacy requests default false; POSIX wire requests stay unchanged.
Windows signals are rejected. Disconnect cleanup must finish before
reconnection; a native cleanup timeout stops the Agent loop rather than
allocating a new registry. Shared control credential semantics remain
unchanged; there is no new per-user session ACL. No deployment or
unrestricted shell support is enabled by this change.

### Windows ConPTY loopback end-to-end regression

The native Windows smoke suite includes a watchdog-bounded subprocess
test that starts the real Gateway HTTP/WebSocket server on an ephemeral
loopback port and the actual Agent loop. It uses isolated temporary
registry/audit files and generated test credentials, never production
settings. The in-process MCP client invokes start_pty through the real
GatewayClient HTTP path; remaining requests use the same GatewayClient.
Checks cover command discovery, unauthorized and reused approvals,
argument rejection, native echo input/output and character offsets,
resize, session listing, cancel/discard and process termination. Closing
the real WebSocket tests Job cleanup before reconnect, stale-session
rejection and absence of input contents/approval secrets in the audit.
The test does not exercise external TLS, OAuth, SCM or a physical host.

### Windows SCM read-only foundation

The Windows SCM backend opens only the local manager with CONNECT or
ENUMERATE_SERVICE rights and individual services with QUERY_STATUS.
QueryServiceStatusEx provides a service-state snapshot; PID is omitted
for stopped/start-pending/stop-pending/unknown states and is not treated
as a unique service identity. EnumServicesStatusExW returns a bounded
first page (256 KiB native buffer, at most 500 returned records) with
explicit truncation. Enumeration is local-only for now. The existing
service_status protocol is reused for an opt-in personal-mode Windows
Agent (windows_scm_read_enabled, default false). Its native sub_state
is authoritative; active_state is a compatibility projection, not a
systemd state. No service configuration, executable path, account,
drivers enumeration, event logs, action or installer is implemented.
An SCM query timeout does not forcibly interrupt the OS RPC; a process-wide
single-flight lock rejects overlapping queries until the native call returns.
No service mutation is performed. Native CI queries EventLog and an absent name.

### Windows SCM service inventory API

The new list_windows_services MCP tool uses a capability-gated HTTP
endpoint and the existing Agent WebSocket. Both Gateway and Agent
require personal mode and windows_scm_read_enabled. Only a Windows
Agent advertising service.list_windows_scm can receive the request.
The bounded response includes internal name, display name, native state,
observed PID and numeric service type; no executable path or account.
The first native page is explicitly truncated if incomplete; no stable
pagination or complete inventory claim. List and status share the same
process-wide single-flight guard, including after RPC timeouts. No
service mutation is introduced. The Windows loopback E2E also exercises
the list and status requests through real transport and MCP.

### Sanitized Windows SCM configuration

QueryServiceConfigW uses SERVICE_QUERY_CONFIG on a local service and a
bounded 8 KiB buffer; pointers and UTF-16 dependency lists are checked
within the returned allocation. QueryServiceConfig2W optionally supplies
delayed automatic start; unavailable optional metadata is null. Only
Win32 service configuration is projected. The remote response includes
start type, error control, service type, dependency names (including
group markers), account category and whether a binary is configured.
Raw executable paths, command lines, actual account names, credentials,
and registry data are intentionally not returned. Separate default-off
windows_scm_config_enabled plus existing read opt-in and Personal mode
are required at both Gateway and Agent. The new windows_service_config
MCP tool shares the process-wide single-flight lock with list/status.
No config change, service action or process identity guarantee.


### macOS launchd isolated read-only observation

The internal adapter uses the fixed native /bin/launchctl print service-target
command, never a shell or caller-controlled UID, argv or environment. The system
scope and the Agent's own non-root user/gui scopes are separate; a GUI domain
may be absent in headless sessions. The diagnostic output is not a stable API,
so only recognized state and PID fields are projected. Unknown layouts return
unknown rather than implying a stopped service. Raw output, command arguments,
environment and native error strings are never exposed. Output is capped at
256 KiB and the child process is killed on timeout or output overflow.
Native CI observes an existing Apple service without changing it. Remote API,
service listing, configuration and mutation remain separate gates. No production
configuration or deployment is changed.

### macOS launchd status API integration

The separate launchd_service_status MCP tool and /services/macos/status route
require Personal mode, macos_launchd_read_enabled on both Gateway and Agent,
macOS platform identity and service.status_macos_launchd capability. The Agent
queries only the requested service target and its own UID in user/gui scopes.
One worker at a time holds the launchd query lock through native completion;
queued workers cannot start after their deadline. Results use a bounded state
and PID schema, with fixed error codes and identity validation at Gateway.
No service action, listing, configuration or log permission is introduced.

### macOS launchd bounded domain listing (internal)

Use fixed launchctl print domain-target with the same local UID restriction.
Interpret only the direct services table, return valid labels and observed PIDs,
and never claim that a zero/missing PID proves a stopped service. Return at most
500 sorted unique entries, with separate truncation and unparsed-row indicators.
Reject missing, ambiguous or oversized tables; native output is capped at 1 MiB.
The diagnostic format is not a stable API and listing is not a complete inventory.
No remote list endpoint or additional capabilities are enabled in this slice.

### macOS launchd list API integration

The separate list_launchd_services tool and /services/macos/list endpoint require
Personal mode and both macos_launchd_read_enabled and macos_launchd_list_enabled
on Gateway and Agent, plus the service.list_macos_launchd capability. The native
list and status share a single worker lock and original request deadline.
The response is limited to labels, optional observed PID and explicit partial-list
indicators. Gateway validates domain, request identity and requested count.
No pagination, configuration reading or service mutation is enabled by this slice.

### macOS launchd runtime configuration projection (internal)

The service-specific launchctl print result is projected to recognized service
kind, observed runatload and keepalive flags, and program/argument presence.
Missing or ambiguous flags are unknown, not false. This is diagnostic runtime
metadata rather than a complete original plist or conditional KeepAlive policy.
No plist path is followed, no argument, environment, executable path or username
is returned. Existing local UID, timeout and bounded output policies apply.
Remote configuration API and service mutation remain separate delivery gates.

### macOS launchd configuration API integration

The launchd_service_config MCP tool and /services/macos/config endpoint require
Personal mode, macos_launchd_read_enabled and macos_launchd_config_enabled on
both Gateway and Agent, plus service.config_macos_launchd capability. The result
schema permits only recognized service kinds and true-or-unknown observations.
Status, listing and configuration share the native query lock and deadline.
The Gateway validates request identity, label and domain; audit records omit
configuration contents. This is read-only and never opens a reported plist path.

### Native Agent installer planning

The read-only remote-mcp-install plan CLI reports native OS, user scope,
Python environment and suggested per-user installation paths. It does not
modify credentials, register autostart or install artifacts. The existing
Linux release and deployment paths remain unchanged. See native-installer.md.
