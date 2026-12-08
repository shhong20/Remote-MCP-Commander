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
