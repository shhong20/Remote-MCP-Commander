# Changelog

## 0.74.0 — proposed, not published

Integration baseline: main a1e8bb8 (PRs #76, #77, #80).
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
- Opt-in read-only Ollama and NVIDIA status reporting.
- Default-off Linux development profile readiness diagnostics, with
  independent Gateway/Agent registration, metadata identity observations,
  existing Python lookup status and required audit records.

### Fixed

- Recover truncated final audit records without relaxing chain verification.
- Preserve structured command/transport error diagnostics.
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

The integration baseline passed all four main CI jobs:
1,460 passed, 177 skipped, 2 warnings, no failures.
https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48711014820

The version bump requires its own CI and package verification. Publication
requires the existing dedicated trusted package signature; deployment and
release activation require separate authorization and trusted release evidence.
No tag, GitHub release, signing key operation or operational deployment is
authorized by this preparation branch.
