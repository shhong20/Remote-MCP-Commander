"""Hosted Linux reference inventory; not a production trust enrollment tool."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
from pathlib import Path

from remote_mcp_commander.native_bootstrap import verify_bootstrap_prefix
from remote_mcp_commander.native_linux_linkage import parse_elf_linkage


def _linkage_inventory(root: Path, files: dict[str, str]) -> dict:
    """Read ELF declarations of the verified reference, never use ldd."""
    readelf = Path("/usr/bin/readelf")
    if not readelf.is_file():
        raise RuntimeError("hosted GNU readelf unavailable")
    records = {}
    for name, digest in sorted(files.items()):
        path = root / name
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
        if len(records) >= 512:
            raise RuntimeError("reference ELF inventory bound exceeded")
        result = subprocess.run(
            [str(readelf), "-W", "-l", "-d", "--", str(path)],
            cwd=root, env={"LC_ALL": "C", "LANG": "C"},
            capture_output=True, text=True, encoding="utf-8", check=True, timeout=15,
        )
        if result.stderr:
            raise RuntimeError("reference ELF metadata diagnostic")
        records[name] = {
            "sha256": digest, **parse_elf_linkage(result.stdout),
        }
    executable = records.get("bin/python3.11", {})
    if not executable.get("interpreter") or not executable.get("needed"):
        raise RuntimeError("reference executable linkage not recorded")
    if not any(
        Path(name).name.startswith("_ssl.") and item["needed"]
        for name, item in records.items()
    ):
        raise RuntimeError("reference SSL module linkage not recorded")
    return {
        "schema_version": 1,
        "scope": "static ELF declarations within hosted reference prefix",
        "elf_files": records,
        "declared_libraries": sorted({
            library for item in records.values() for library in item["needed"]
        }),
        "declared_interpreters": sorted({
            item["interpreter"] for item in records.values() if item["interpreter"]
        }),
        "external_dependency_trust_verified": False,
        "interpreter_provenance": False,
    }


def main() -> None:
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or sys.platform != "linux"
    ):
        raise RuntimeError("hosted Linux qualification only")
    root = Path(os.environ["COMMANDER_REFERENCE_PREFIX"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if root != temp / "cpython-reference" or root == Path(sys.base_prefix).resolve():
        raise RuntimeError("dedicated reference prefix required")
    executable = root / "bin" / "python3.11"
    result = subprocess.run(
        [str(executable), "-I", "-B", "-c",
         "import ssl, sqlite3, sys, json; "
         "print(json.dumps([sys.version.split()[0], sys.base_prefix, sys.executable]))"],
        cwd=temp, capture_output=True, text=True, check=True, timeout=30,
    )
    version, prefix, base = json.loads(result.stdout)
    if version != "3.11.18" or Path(prefix) != root or Path(base) != executable:
        raise RuntimeError("reference interpreter identity mismatch")
    files = {}
    total = 0
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or path.resolve(strict=True) != path:
            raise RuntimeError("unsupported reference layout")
        total += info.st_size
        if len(files) >= 20_000 or total > 2 * 1024**3 or info.st_size > 128 * 1024**2:
            raise RuntimeError("reference inventory bound exceeded")
        files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    raw = json.dumps(
        {"schema_version": 1, "files": files},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    digest = hashlib.sha256(raw).hexdigest()
    # The verifier runs under the independently provisioned CI Python, not
    # under the reference interpreter. Supply its observed prefix for this
    # test only. This is not a production activation path.
    original_prefix, original_base = sys.base_prefix, sys._base_executable
    try:
        sys.base_prefix, sys._base_executable = str(root), str(executable)
        checked = verify_bootstrap_prefix(manifest=files, expected_manifest_sha256=digest)
    finally:
        sys.base_prefix, sys._base_executable = original_prefix, original_base
    if not checked["prefix_file_coverage_matched"] or checked["interpreter_provenance"]:
        raise RuntimeError("reference coverage not verified")
    linkage = _linkage_inventory(root, files)
    try:
        sys.base_prefix, sys._base_executable = str(root), str(executable)
        rechecked = verify_bootstrap_prefix(manifest=files, expected_manifest_sha256=digest)
    finally:
        sys.base_prefix, sys._base_executable = original_prefix, original_base
    if rechecked != checked:
        raise RuntimeError("reference coverage changed during linkage inventory")
    linkage_raw = json.dumps(
        linkage, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    linkage_digest = hashlib.sha256(linkage_raw).hexdigest()
    output = temp / "cpython-reference-evidence"
    output.mkdir(mode=0o700)
    (output / "manifest.json").write_bytes(raw)
    (output / "elf-linkage.json").write_bytes(linkage_raw)
    (output / "manifest.sha256").write_text(digest + "\n", encoding="ascii")
    (output / "reference.json").write_text(json.dumps({
        "scope": "hosted Linux reference qualification only",
        "python_version": version, "architecture": platform.machine(),
        "source_sha256": "5f62711b12470fd435f83f1451c1b1ef4a179aebc715c716874b0967567d814e",
        "manifest_sha256": digest, "files_checked": checked["prefix_files_checked"],
        "prefix_file_coverage_matched": True,
        "elf_linkage_sha256": linkage_digest,
        "elf_files_checked": len(linkage["elf_files"]),
        "external_dependency_trust_verified": False,
        "interpreter_provenance": False, "activation_ready": False,
    }, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(f"REAL_LINUX_REFERENCE_PREFIX_PASS files={len(files)} manifest={digest}", flush=True)
    print(f"REAL_LINUX_REFERENCE_ELF_PASS files={len(linkage['elf_files'])}", flush=True)


if __name__ == "__main__":
    main()
