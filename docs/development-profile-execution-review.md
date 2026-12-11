# Development profile execution: design review checkpoint

Status: proposed design only, based on main 37a88a0 (v0.74.0).
No new execution capability, approval operation, transport endpoint, command
registration, runtime configuration change or release activation is introduced.

## Existing boundary

The v0.74.0 readiness tools describe metadata, not permission. A declared
profile may be metadata_ready while the existing resolver remains unresolved
or mismatched. The local preflight contract checks synthetic approval and
audit evidence; preflight_checked is not a dispatch grant. Neither diagnostic
may be used as an alternate route for a rejected command.

The existing executor and independent Gateway and Agent policies remain the
authoritative execution boundary. This includes provider-level restrictions.
A failed lookup or denied request remains denied: no path expansion, executable
substitution, wrapper, shell fallback, alternate transport or self-approval.
Any change to the operator-managed configuration or execution policy requires
a separate authorized review, not a result of profile discovery.

## Scope and acceptance gates

| Gate | Evidence needed | Present status |
| --- | --- | --- |
| A. Registration | Matching independent operator declarations and existing tool permissions | Metadata policy implemented |
| B. Identity | Fresh verified executable identity, dependency/import trust, existing resolver compatibility | Metadata only; runtime trust not established |
| C. Request binding | Authenticated request identity, connection identity and exact effective context | Local binding/readiness contract only |
| D. Approval | Existing independent administrator authorization; one-use grant; mandatory audit | Synthetic local preflight only |
| E. Execution boundary | Independently reviewed existing executor path; no alternate path on denial; safe failure and cancellation | Not implemented for profiles |
| F. Platform qualification | Approved isolated tests of supported OS/runtime combinations | Not qualified for profile execution |

The first qualification target is a Linux local test fixture that is already
permitted by the existing executor. Fixed version checks are the initial
functional acceptance case; arbitrary Python programs, arbitrary pytest
targets, caller-controlled environment overrides, interactive sessions,
Conda activation and Ollama inference are outside this checkpoint.

Existing runtime identity comparisons do not attest all ancestors, interpreter
content, dynamic libraries, installed packages, startup hooks or imports.
They do not close the check-to-use race. Successful metadata inspection must
not be interpreted as a secure executable binding. A security reviewer must
assess these limitations before any new live execution integration.

## Review and regression evidence

Retain the existing tests for unknown profile, denied mode, stale metadata,
missing package, unresolved or mismatched executable, wrong context, missing
or consumed approval, and audit failure. In addition, before qualifying any
future live execution feature, require negative tests for policy revocation,
connection replacement, stale replies, unavailable audit, unexpected request
fields, output bounds, timeout and cancellation. A denied test must show
that no process was launched and no command policy was modified.

No provider-level denial may be retried through an alternate execution
mechanism. A local authorized fixture success is not proof that a remote
request is permitted. Keep the public readiness interface read-only until
all applicable review and acceptance gates are satisfied.

## Release boundary

Keep the signed v0.74.0 candidate unchanged. It is trusted only within its
isolated candidate key directory, not the operational publication or
activation trust domain. New development remains on a separate branch.
No signing, new tag, publication, operational key registration or deployment
is implied by this review.
