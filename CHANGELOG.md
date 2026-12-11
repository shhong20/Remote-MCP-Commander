# Changelog

## 0.74.0 — proposed, not published

Integration baseline: main 7ebfa70 (through PR #84), with audit correlation
and native capability documentation consolidated in the release candidate.
The version is a minor increment from the published v0.73.0 tag.

### Added

- Native cross-platform Agent foundations for Linux, Windows and macOS.
- Windows Job-owned process and session lifecycle, opt-in native terminal
  and PowerShell query profiles, verified file and directory workflows,
  bounded search and streaming transfer, recovery and SCM controls.
- macOS LaunchAgent inspection and opt-in service controls.
- Native installation, runtime qualification, signed-package and
  dependency-closure evidence and activation checks.
- Bounded, opt-in POSIX development environment inventory and structured
  command discovery errors.
- Opt-in read-only Ollama and NVIDIA status reporting, including bounded model
  metadata and loaded context length.
- Verified opt-in Windows development environment metadata discovery and
  improved POSIX virtualenv metadata parsing.
- Optional structured command session and PTY snapshot diagnostics.
- Bounded Gateway audit request correlation IDs for command preflight failures.
- Default-off Linux development profile readiness diagnostics, with
  independent Gateway/Agent registration, metadata identity observations,
  existing Python lookup status and required audit records.

### Fixed

- Recover truncated final audit records without relaxing chain verification.
- Preserve structured command/transport error diagnostics.
- Match MCP audit query limits to Gateway validation.
- Preserve the validated Gateway correlation ID in structured command errors.
- Clarify native platform capability and working-directory limitations.
- Normalize POSIX wheel build umask for reproducible package permissions.
- Return bounded diagnostic errors when mandatory readiness audit fails.

### Compatibility and boundaries

- Existing command permissions and production settings are unchanged.
- Feature support varies by OS and explicit operator configuration.
  Cross-platform CI success does not imply that every feature works on all OSes.
- Profile readiness requires Linux O_PATH. It does not execute Python or pytest,
  attest package contents, change PATH, or authorize a future execution.
- The profile execution approval contract remains local-only test scaffolding.
  No new profile-based remote execution or live approval endpoint is released.
- No Python 3.14 runtime migration is included. Hosted qualification evidence
  is not production interpreter provenance or an activation authorization.

### Verification

The earlier integration baseline (a1e8bb8) passed all four main CI jobs:
1,460 passed, 177 skipped, 2 warnings, no failures.
https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48711014820

PR #84 passed its eight push/PR CI jobs, with 1,491 passed and 180
skipped in the PR regression. The consolidated release candidate requires
fresh complete multi-platform CI and package verification against its exact
final commit. Previously signed candidate artifacts for other commits must
not be reused. Publication requires a dedicated trusted package signature;
deployment and release activation require separate authorization and trusted
release evidence. This changelog does not assert that a tag or release has
been published.
