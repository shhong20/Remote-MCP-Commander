"""Read-only CPython 3.11 source publisher verification for release operators.

Use an independently provisioned Sigstore client and production trust roots.
This is not an installer, a runtime provenance certificate or activation authority.
"""
from __future__ import annotations

import hashlib
import re
import stat
from pathlib import Path

from remote_mcp_commander.package import _read_small_regular
from remote_mcp_commander.runtime_lock import RuntimeLockError

_DIGEST = re.compile(r"[a-f0-9]{64}")
_SOURCE = re.compile(r"Python-3\.11\.(?:0|[1-9][0-9]*)\.(?:tgz|tar\.xz)")
_IDENTITY = "pablogsal@python.org"
_ISSUER = "https://accounts.google.com"


def _read_input(path: Path, *, limit: int, label: str) -> bytes:
    if not path.is_absolute() or path.resolve(strict=True).parts != path.parts:
        raise RuntimeLockError("canonical absolute publisher input required")
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
            or not (stat.S_ISREG(info.st_mode) if item == path else stat.S_ISDIR(info.st_mode))
        ):
            raise RuntimeLockError("unsupported publisher input path")
    before = path.lstat()
    raw = _read_small_regular(path, limit=limit, label=label)
    after = path.lstat()

    def identity(info):
        return (
            info.st_dev, info.st_ino, info.st_size, info.st_mode,
            info.st_mtime_ns, info.st_ctime_ns,
        )

    if identity(before) != identity(after) or len(raw) != before.st_size:
        raise RuntimeLockError("publisher input changed while reading")
    return raw


def _verify_sigstore(artifact: bytes, raw_bundle: bytes) -> None:
    # Optional release-tool dependency, not part of the installed Agent runtime.
    # Fail closed if the independently provisioned verifier or trust data is absent.
    try:
        from sigstore.models import Bundle
        from sigstore.verify import Verifier
        from sigstore.verify.policy import Identity
    except ImportError as exc:
        raise RuntimeLockError("trusted Sigstore release verifier unavailable") from exc
    try:
        bundle = Bundle.from_json(raw_bundle)
        Verifier.production(offline=True).verify_artifact(
            artifact, bundle, Identity(identity=_IDENTITY, issuer=_ISSUER),
        )
    except Exception as exc:
        raise RuntimeLockError("CPython publisher signature verification failed") from exc


def verify_cpython_source_publisher(
    *, artifact: Path, bundle: Path, expected_artifact_sha256: str,
) -> dict:
    """Authenticate bounded source bytes against the fixed 3.11 publisher policy.

    The expected digest must come from an independent release reference, not
    the candidate itself. Inputs are read only, never extracted or executed.
    A valid artifact signature does not attest a subsequently built interpreter.
    """
    if (
        not isinstance(expected_artifact_sha256, str)
        or not _DIGEST.fullmatch(expected_artifact_sha256)
        or not _SOURCE.fullmatch(artifact.name)
        or bundle.name != artifact.name + ".sigstore"
    ):
        raise ValueError("explicit CPython 3.11 source artifact and digest required")
    raw = _read_input(artifact, limit=128 * 1024**2, label="CPython source artifact")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_artifact_sha256:
        raise RuntimeLockError("CPython source artifact digest mismatch")
    materials = _read_input(bundle, limit=4 * 1024**2, label="CPython Sigstore bundle")
    _verify_sigstore(raw, materials)
    return {
        "publisher_signature_verified": True,
        "artifact_sha256": digest,
        "bundle_sha256": hashlib.sha256(materials).hexdigest(),
        "artifact_name": artifact.name,
        "signer_identity": _IDENTITY, "oidc_issuer": _ISSUER,
        "interpreter_provenance": False, "activation_ready": False,
    }
