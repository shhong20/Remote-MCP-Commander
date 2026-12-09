# Basic cross-platform connection acceptance

Scope: review existing capabilities and evidence. This is not an installation
procedure, deployment authorization, or a replacement for managed native
distribution approval.

## Observed evidence

| Target | Evidence | Limitation |
| --- | --- | --- |
| Existing WSL | User's existing MCP plugin returned a connected v0.73.0 device using protocol v1 | Only device listing was observed in that session; no migration attempted |
| Linux | Hosted native smoke and isolated TLS ping/health fixture passed | Not an end-user installation or a live ChatGPT connection |
| Windows native | Hosted native smoke and isolated TLS ping/health fixture passed | WSL evidence is not native Windows evidence; live client connection not observed |
| macOS | Hosted native smoke and isolated TLS ping/health fixture passed | Hosted runner is not the user's Mac; live client connection not observed |

The hosted evidence is from commit 602f4a8, Push CI 48225773839 and
PR CI 48225781352 (eight successful jobs). The full regression reported
1292 passed and 177 skipped in each run. Subsequent changes require their
own review. The v0.73.0 package version alone does not establish identical
source revisions across the deployed WSL device and the feature branch.

## Review checklist

- Record OS, architecture, Python version and package revision separately.
- Distinguish package/environment compatibility from actual client connection.
- Record read-only device discovery, identity, negotiated protocol and health
  evidence for each intended target; do not infer live success from fixtures.
- Record authorized access and rejection evidence separately.
- Preserve existing TLS, identity, allowed-root, audit and mutation approval
  boundaries; no broadening of permissions is part of this scope.
- Document any supported capability limitations rather than treating every
  operating system as identical.

The existing deployment doctor is an offline configuration check, not
evidence of live connection. Existing tunnel and OAuth documentation describe
separate connection arrangements; neither is automatically required or
approved for a user's already working deployment.

## Deferred work

Python 3.14 migration, third-party Python distribution experiments and
managed native installer qualification remain separate. Their failure or
deferral does not invalidate the observed basic compatibility evidence,
and basic compatibility does not authorize managed installation.

No new devices, registrations, credentials, network exposure, service
changes, package installation or production activation are authorized by
this review.
