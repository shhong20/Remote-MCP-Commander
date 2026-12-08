# Locked runtime wheel inputs

A reproducible application wheel is not enough to make a runtime reproducible. Dependency ranges still need to be resolved into an exact wheel set for a concrete Python/platform target.

`remote-mcp-runtime` creates a runtime bundle from an already trusted signed package bundle:

```text
signed package bundle
  -> pip wheel-only dependency resolution
  -> wheelhouse/
  -> runtime-lock.json
  -> offline pip closure verification
```

The resolver contract remains CPython 3.11 and `pip==26.2.1`. Linux x86_64 retains its original v1 target format. Experimental native macOS x86_64/arm64 targets bind the exact sysconfig platform tag (including universal2 where reported). Windows x64 target inspection is supported, but runtime lock creation, signing and intake remain blocked pending native trust-path ACL and reparse verification. Windows ARM64 and Linux ARM64 are not enabled.

## Create and verify

```bash
remote-mcp-runtime lock \
  --package-bundle /srv/rmc/package-0.20.0 \
  --trusted-package-keys /etc/remote-mcp-commander/trusted-package-keys \
  --output /srv/rmc/runtime-0.21.0

remote-mcp-runtime verify \
  --runtime-bundle /srv/rmc/runtime-0.21.0 \
  --package-bundle /srv/rmc/package-0.20.0 \
  --trusted-package-keys /etc/remote-mcp-commander/trusted-package-keys
```

Lock creation verifies the package signature first, downloads wheel artifacts only, and records the package-manifest SHA-256 and signing key ID so the runtime closure cannot silently be rebound to another package.

## Lock contents

`runtime-lock.json` records:

- trusted package-manifest SHA-256, package signing key ID, commit/tree SHA, and package version
- Python implementation/version, OS, machine, platform tag, and exact pip resolver version
- every wheel's project name, normalized name, version, filename, SHA-256, byte size, and declared wheel tags
- the fact that resolution is wheel-only

The wheelhouse is exact-set checked and must not be group/world writable. The lock itself is written read-only on POSIX.

Verification performs a fully offline `pip install --dry-run --ignore-installed --no-index --only-binary=:all: --find-links ... --report ...` and requires the resolved project/version set to match the lock exactly. This catches missing, unnecessary, incompatible, or dependency-incomplete wheelhouses.

## Trust boundary

This stage locks and validates dependency inputs. Use the separate runtime publication layer to authenticate the exact lock before a deployment host accepts the wheelhouse.

See `runtime-publication.md` for the domain-separated Ed25519 signature, trust store, rotation, and `remote-mcp-runtime sign|verify-trusted` contract.

The lock also does not claim that the final virtual-environment directory is byte-for-byte reproducible. Installation paths, generated scripts, bytecode policy, and platform/runtime details remain separate from the exact input-wheel guarantee.

Use remote-mcp-runtime target --json to inspect the selected interpreter without
resolving dependencies. Native macOS verification compares the complete target,
including architecture and platform tag, before resolving the wheelhouse.
This is not cross-compilation, cross-host compatibility inference or a new
signature format. The existing package and runtime signature domains remain
unchanged. Hosted macOS fixture CI tests the signed wheelhouse lifecycle with
a small dependency-free project; the full application wheelhouse and each
architecture still require separate native release qualification.

## Windows trust-path preflight (internal)

The isolated windows_trust_paths module inspects four disjoint local fixed-drive
roots (package, runtime, package keys and runtime keys). It checks canonical
paths, protected explicit current-user DACLs, non-reparse handles, single-link
files and default data streams. It bounds depth and total entries, pins handles
and rechecks identities, ACLs and directory membership on successful exit.
SYSTEM and Administrators remain trusted. External ancestor protection and
same-user/privileged exclusion remain operator prerequisites. This is metadata
preflight, not signature verification or runtime installation. Windows intake
remains disabled until trusted reads, protected staging, interpreter validation
and the real signed-runtime lifecycle are integrated and tested.

## Windows signed inputs (experimental)

remote-mcp-runtime verify-windows-inputs takes the same four input paths as
verify-trusted. It uses the current native CPython interpreter and retains
Windows trust-tree handles through the existing Ed25519 runtime and package
signature checks, exact target matching, manifest binding and wheel byte/hash
and metadata validation. Success requires the final handle recheck. The result
explicitly sets install_ready and dependency_closure_verified to false. No pip
resolution or installation is performed, and the normal Windows runtime lock,
sign and verify-trusted gate is still closed. Native signed fixture and offline
resolver verification, trusted interpreter and protected staging remain gates.

The Windows native CI fixture generates two inert valid wheels, a normalized
source tar, a signed package manifest and a separately signed runtime lock with
ephemeral Ed25519 keys. It uses explicit creation-time protected ACLs, exercises
the real signed-input verifier, resolves the fixture dependency offline under
pinned handles, and rejects wheel, lock, public-key and signature tampering.
The fixture-only pip test does not enable general Windows dependency resolution.
Before enabling that path, reject direct URL requirements, isolate pip config
and environment, and qualify a protected interpreter and staging environment.

### Optional isolated Windows dependency closure

Add --verify-dependencies to verify-windows-inputs to opt in to the hardened
wheel-only resolver under the pinned trust-tree handles. The resolver rejects
all direct URL requirements (including inactive markers), invalid requirements,
legacy Requires metadata and inconsistent wheel filename/metadata tags. It
uses the current trusted interpreter in isolated mode, an allowlisted process
environment, disabled pip configuration, no index, no cache and a time bound.
The report must identify exactly the authenticated local wheel filenames,
versions and SHA-256 hashes, with the pinned pip version. No installation is
performed; install_ready remains false. This is not OS-level network isolation;
trusted Python/pip, protected scratch paths and external ancestors remain
operator prerequisites. Existing Linux/macOS resolution remains unchanged.
