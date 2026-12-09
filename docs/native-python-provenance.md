# Native Python provenance release gate

Status: design contract, not a production attestation. The native installer
continues to return activation_ready=false and interpreter_provenance=false.

## Distinguish evidence

- Hosted CI fixture hashes demonstrate repeatable installed-file integrity and
  TLS E2E behavior. They do not authenticate a Python publisher.
- An independently retained manifest digest authenticates the exact selected
  file map; exact-prefix mode also checks regular-file coverage of a dedicated
  prefix. It does not prove that the prefix was built from a trusted artifact.
- Publisher verification, protected installation, and external loader/dependency
  trust are additional requirements. Do not infer these from a local hash.

## Acquisition policy

Retain the existing qualified CPython 3.11 target until a version change has
its own compatibility qualification. Do not silently select a new version,
download a runtime on an end-user device, or enroll the running installation
as its own trust baseline.

| Platform | Proposed release evidence | Qualification still needed |
| --- | --- | --- |
| Windows | Exact official CPython full installer, SHA-256, publisher Authenticode and applicable Sigstore verification | Dedicated prefix layout, launcher and DLL closure, protected installation |
| macOS | Exact official CPython installer, SHA-256, Developer ID Installer and applicable Sigstore verification | Framework/symlink layout, code signature and native dependency closure |
| Linux | Exact signed CPython source archive, or independently approved signed distributor package set | Controlled build or package provenance, dedicated prefix, ELF loader and dependencies |

The Windows embeddable ZIP is not a drop-in replacement for the current
venv/pip workflow. Shared system prefixes and linked layouts are not accepted
by the current exact-prefix verifier. A macOS framework layout may need a
separately qualified approach, not an exception that follows arbitrary links.

Official references:
- https://www.python.org/downloads/metadata/sigstore/
- https://www.python.org/downloads/
- https://docs.python.org/3.11/using/windows.html

## Qualification evidence as of 2026-12-09

These results are hosted CI qualification evidence, not release authorization.

| Scope | Observed result | CI run |
| --- | --- | --- |
| CPython 3.11.18 signed Linux source and independent prefix | 8,068 regular files; 73 ELF declarations; 15 external candidate paths recorded | [48210874471](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48210874471) |
| Windows/macOS CPython 3.11.9 and 3.14.11 official installers | Four digest, Sigstore and native signature checks passed; installers not executed | [48211765310](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48211765310) |
| Hosted CPython 3.14.10 initial and installer-policy compatibility | Ubuntu 116 passed; Windows 113 passed/3 skipped; macOS 115 passed/1 skipped | [48213219824](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48213219824) |
| Hosted CPython 3.14.10 including actual release-policy rejection | Ubuntu 135 passed; Windows 132 passed/3 skipped; macOS 134 passed/1 skipped | [48214094262](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48214094262) |
| Independent CPython 3.14.11 Linux source build | Verified source signature; exact interpreter and SSL/SQLite/hashlib import smoke passed | [48214373396](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48214373396) |
| Independent CPython 3.14.11 Linux and macOS source builds | Linux 135 passed; macOS ARM64 134 passed/1 skipped; dependency checks passed | [48214777375](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48214777375) |
| Official CPython 3.14.11 Windows installer, disposable CI | Exact-version project compatibility: 132 passed, 3 skipped | [48215317926](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48215317926) |

The Linux external records are cache candidates and local package attribution,
not proof of the loader's actual selection or a signed package provenance chain.
The historical 3.11.9 installers are signature fixtures only, not approved
production runtimes. The 3.14.11 signature result does not establish installed
runtime compatibility; the exact version was unavailable through setup-python
in run 48212354462. The subsequent 3.14 series probe resolved to 3.14.10.
The independent Linux 3.14.11 build passed standard-library smoke with
OpenSSL 3.5.5 and SQLite 3.46.1. Its build log reports six missing optional
modules: _bz2, _dbm, _gdbm, _tkinter, _uuid, and readline. This is not a
complete distribution; the subsequent project probe passed separately.
The macOS ARM64 source build uses OpenSSL 3.5.9 and SQLite 3.51.0,
and lacks the optional _gdbm and _tkinter modules.

The package builder and runtime lock remain explicitly bound to CPython 3.11.
Do not interpret the 3.14 probe as permission to widen those policies. Initial exact-version project compatibility is verified on the three hosted OS.
Full reference coverage, platform-specific dependency trust, full project
regression on the candidate version, and independent release qualification
remain outstanding. These probes do not authorize a Python version change.

## Hosted reference stability evidence

The exact CPython 3.14.11 compatibility and selected integrity probes passed
442 tests, with five platform-specific skips and no failures. Eight
package-builder tests per OS were deselected because the release builder
remains restricted to 3.11.

| Platform | Files checked before and after | Manifest SHA-256 | CI run |
| --- | ---: | --- | --- |
| Linux | 8421 | `2f896541b4596e3f476de8d2ac2ee6172e30005a518b06226d5250d7cee020ef` | [48216503644](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48216503644) |
| macOS ARM64 | 8426 | `175e4a2a5b4bc640433af3b0c6c69c77552b1502375c311f4e7867bf13b1d533` | [48216503644](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48216503644) |
| Windows AMD64 | 2983 | `442e83fe8a6f53436a8444114cfbd567f06578d3441039166ec753c30ab2b17e` | [48216906818](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48216906818) |

The first Windows post-test inventory failed on file coverage. Suppressing
implicit bytecode writes in hosted CI was followed by a successful retry;
the precise added paths in the original failed run were not recorded.
No manifest exclusions or integrity-policy exceptions were introduced.

These are separate hosted observations, not equivalent distributions or
a signed production trust baseline. Matching file manifests do not cover
external loaders, system libraries, or all installed dependencies. The
reference artifacts are subject to CI retention and are not release authority.

## External dependency evidence boundary

The follow-up POSIX run [48216923405](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48216923405)
passed both before/after inventories with bytecode generation suppressed:
8421 Linux files and 8426 macOS files. This is a separate reference build,
not a reproducible-build assertion.

Keep the following evidence classes separate when reviewing a release:

| Platform | Direct declaration evidence | Additional evidence required |
| --- | --- | --- |
| Linux | ELF interpreter, NEEDED, RPATH and RUNPATH; cache candidates and local package attribution | Actual loader selection, transitive dependencies, independently authenticated distributor packages |
| macOS | Mach-O load commands, including dependency and search-path declarations | Actual loader selection, system shared-cache boundary, code-signature evidence, authenticated third-party library distribution |
| Windows | PE import declarations, including delayed imports | API-set and side-by-side resolution, actual loaded image identities, OS catalog or publisher signatures, protected installation |

No platform may be marked fully authenticated solely from static import
declarations, local ownership metadata, a successful signature check of the
Python installer, or matching hashes captured in one CI job. The current
Python 3.11 release contract is independent of the optional 3.14 migration
experiment. A new runtime candidate remains unapproved until its own
qualification evidence is reviewed; passing compatibility probes is not a
reason to change the production runtime.

## Release review checkpoint (2026-12-09)

The current 3.11 contract and the 3.14 candidate experiment are evaluated
separately. The latest reviewed commit d4af2d8 passed all four Push CI jobs
and all four Pull Request CI jobs:

- [Push CI 48217636912](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48217636912)
- [PR CI 48217643606](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48217643606)

For the 3.14 candidate, Linux static inspection recorded 73 ELF files and
16 external cache candidates in [48217429016](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48217429016).
The 8421-file reference remained unchanged during inspection.
This is not external dependency authentication.

| Review item | Status |
| --- | --- |
| Current 3.11 CI regression | Passed on the reviewed commit |
| Optional 3.14 migration | Deferred; not part of the current release contract |
| Exact approved 3.11 distribution for every target OS/architecture | Not established |
| Independent installed-runtime and external dependency provenance | Incomplete |
| Production native activation authorization | Not established |
| Universal 1.0 release approval | Not established |

Do not infer production approval from the CI matrix. The optional migration
may be deferred, but existing 3.11 provenance and activation requirements
must not be waived. No tag, release, deployment or policy change is authorized
by this checkpoint.

## Supported distribution decision checkpoint

Reviewed 2026-12-09 against the official CPython release notes and lifecycle:

- https://www.python.org/downloads/release/python-31118/
- https://www.python.org/downloads/release/python-3119/
- https://devguide.python.org/versions/

The 3.11 series receives source-only security fixes through October 2027.
The 3.11.9 binary installers are historical fixtures. Their valid publisher
signatures do not imply that later security fixes are included.

| Candidate | Current evidence | Review disposition |
| --- | --- | --- |
| Linux 3.11.18 source | Verified source publisher and isolated reference inventory | Candidate only; independent build and external dependency provenance incomplete |
| Windows/macOS 3.11.9 installers | Official signatures verified | Historical fixture only; not selected for production |
| Windows/macOS maintained 3.11 distribution | No independently approved exact artifact yet | Unresolved; requires distributor, support and provenance review |
| Newer CPython series | Separate 3.14.11 qualification evidence | Deferred migration, not a production policy change |

The current 3.11 contract is unchanged. No runtime is approved by this table.
Before considering distribution selection, require a maintained exact version,
publisher trust, applicable security-fix evidence, target architecture and
layout, and independently reviewed native dependency evidence. Do not make
the historical installer the default to satisfy an incomplete release gate.

The refreshed evidence is available in the hosted CI runs below:

- [Linux reference 48225773870](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48225773870):
  8068 files, 73 ELF declarations, 15 external candidates; artifact 16247342919.
- [Binary publisher 48225749189](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48225749189):
  four successful signature jobs and four evidence artifacts.
- [Push CI 48225773839](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48225773839)
  and [PR CI 48225781352](https://github.com/shhong20/Remote-MCP-Commander/actions/runs/48225781352):
  eight successful jobs at 602f4a8; full-suite 1292 passed, 177 skipped per run.

The five publisher/reference evidence archives have retention through
2027-03-09. Retention is not independent release approval.

## Maintained 3.11 binary distributor candidate

Reviewed 2026-12-09. Astral Python Build Standalone publishes maintained
CPython 3.11.18 archives for multiple platforms. Its releases and public
attestation index are candidate discovery evidence, not proof that any
particular archive has passed our trust policy.

References:
- https://docs.astral.sh/python-build-standalone/
- https://docs.astral.sh/python-build-standalone/distributions/
- https://docs.astral.sh/uv/concepts/python-versions/
- https://github.com/astral-sh/python-build-standalone/releases
- https://github.com/astral-sh/python-build-standalone/attestations

Disposition: shortlist this distributor for independent review, not for
automatic download, installation, or production enrollment. The direct
CPython source route remains an alternative. Historical PSF installers
remain signature fixtures.

Review the exact archive and target architecture, independent expected
digest, verified artifact-specific attestation and build identity, upstream
source version, bundled dependency versions and their security support,
archive layout, licensing, and independent runtime integrity evidence.
Full build archives carry metadata absent from install-only archives;
do not assume that an attestation for a full archive applies to a different
install-only archive. Do not assume that relocatable layouts meet the
existing strict prefix verifier.

No exact Astral artifact digest or attestation has been verified by this
review. This is a third-party distribution, not a PSF official binary.
Production distributor approval remains unresolved; the 3.11 policy and
all activation restrictions remain unchanged.

## Fixed third-party candidate discovery (2026-12-09)

Review tag 20261201 at:
https://github.com/astral-sh/python-build-standalone/releases/tag/20261201

Release notes identify OpenSSL 3.5.10 and libffi 3.8.2 updates. These notes
do not establish the security status or actual contents of any archive.

Candidate names use the prefix cpython-3.11.18+20261201- and suffix
-install_only.tar.gz. Public release/mirror listings identify these targets:

| Target | Metadata status |
| --- | --- |
| x86_64-pc-windows-msvc | Listed; digest and attestation not verified |
| aarch64-pc-windows-msvc | Listed; digest and attestation not verified |
| x86_64-apple-darwin | Listed; digest and attestation not verified |
| aarch64-apple-darwin | Publisher-listed SHA-256 below; bytes and attestation not verified |
| x86_64-unknown-linux-gnu | Listed; digest and attestation not verified |
| aarch64-unknown-linux-gnu | Listed; digest and attestation not verified |

The publisher's listing for the Apple Silicon install-only archive reports
SHA-256 653584400c79b3c1049634c07c37cf84c4068667aa9557f3e9cf3c045cd19bce.
It is an observed metadata value, not a verified artifact digest or an
approved trust root. Other target listings were corroborated by a mirror;
do not rely on the mirror as an independent authority for trust.

The expanded official asset listing was unavailable during this review.
No archive bytes were downloaded, extracted or executed. No artifact
attestation was retrieved or cryptographically verified. No new supported
architecture or runtime approval is implied by this candidate list.

## Independent reference record

For each exact version, OS, and architecture, a trusted release operator must
retain the following outside the installation under review:

1. Publisher artifact identifier, retrieval origin and SHA-256.
2. Verified signature evidence, trusted publisher identity, verification
   policy/version and verifier result. The trusted identity must not be
   inferred from the downloaded artifact itself.
3. Reference provisioning method, build/package inputs, and isolated
   environment identity. Capture a baseline from the independently verified
   reference, not from the candidate being approved.
4. Canonical schema-version-1 file manifest, its independently retained
   SHA-256, expected base executable and candidate launcher hashes.
5. Platform-specific native library and OS loader trust evidence; explicit
   coverage and unresolved exceptions.

The current implementation consumes item 4, but does not verify the publisher
evidence chain or item 5. Never set a full-provenance flag from this record
merely because a field asserts a successful verification.

## Release qualification

- Verify publisher evidence using a trusted verifier and independently
  configured identity/trust roots.
- Provision the isolated reference, then compare the installed runtime against
  its approved manifest using the existing exact-prefix gate where supported.
- Reject missing, additional, changed or ambiguous files and policy downgrade.
- Verify installed package closure and the existing loopback TLS tests.
- Repeat integrity checks after the test. Never use CI fixture keys or hashes
  as release authority.

A failure or unavailable evidence leaves activation blocked. Real registration,
launch authorization and rollback remain separate gates. No production
artifact, publisher signature verification result or full provenance claim
is supplied by this document.
