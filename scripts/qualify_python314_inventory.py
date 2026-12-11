"""Hosted CI-only before/after inventory of the independently provisioned 3.14 reference.

This observes file stability; it does not enroll a trusted production runtime.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from pathlib import Path

from remote_mcp_commander.native_bootstrap import (
    _file_sha256,
    _prefix_snapshot,
    verify_bootstrap_prefix,
)


def main() -> None:
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or sys.version_info[:2] != (3, 11)
        or len(sys.argv) != 2
        or sys.argv[1] not in {"capture", "verify"}
    ):
        raise RuntimeError("hosted independent verifier only")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    root = temp / "python314-reference"
    if root.resolve(strict=True) != root or not root.is_dir():
        raise RuntimeError("dedicated reference prefix required")
    executable = root / ("python.exe" if os.name == "nt" else "bin/python3.14")
    output = temp / "python314-reference-evidence"
    manifest = output / "manifest.json"
    digest_file = output / "manifest.sha256"
    if sys.argv[1] == "capture":
        before = _prefix_snapshot(root)
        files = {
            name: _file_sha256(root / name, allow_empty=True)
            for name, item in sorted(before.items()) if stat.S_ISREG(item[0])
        }
        if _prefix_snapshot(root) != before:
            raise RuntimeError("reference changed during capture")
        raw = json.dumps({"schema_version": 1, "files": files},
                         sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        digest = hashlib.sha256(raw).hexdigest()
    else:
        raw = manifest.read_bytes()
        digest = digest_file.read_text(encoding="ascii").strip()
        files = json.loads(raw)["files"]
        current = {
            name for name, item in _prefix_snapshot(root).items()
            if stat.S_ISREG(item[0])
        }
        added = sorted(current - files.keys())
        missing = sorted(files.keys() - current)
        if added or missing:
            print(json.dumps({
                "added_count": len(added), "missing_count": len(missing),
                "added_sample": added[:20], "missing_sample": missing[:20],
            }), flush=True)
    saved = sys.base_prefix, sys._base_executable
    try:
        sys.base_prefix, sys._base_executable = str(root), str(executable)
        result = verify_bootstrap_prefix(manifest=files, expected_manifest_sha256=digest)
    finally:
        sys.base_prefix, sys._base_executable = saved
    if (
        hashlib.sha256(raw).hexdigest() != digest
        or not result["prefix_file_coverage_matched"]
        or result["interpreter_provenance"]
        or result["full_distribution_verified"]
    ):
        raise RuntimeError("reference inventory mismatch")
    if sys.argv[1] == "capture":
        output.mkdir(mode=0o700)
        with manifest.open("xb") as stream:
            stream.write(raw)
        with digest_file.open("x", encoding="ascii") as stream:
            stream.write(digest + "\n")
    if sys.argv[1] == "verify" and sys.platform == "linux":
        from qualify_python_reference import _external_inventory, _linkage_inventory

        linkage = _linkage_inventory(root, files, executable_name="bin/python3.14")
        external = _external_inventory(linkage)
        saved = sys.base_prefix, sys._base_executable
        try:
            sys.base_prefix, sys._base_executable = str(root), str(executable)
            checked = verify_bootstrap_prefix(manifest=files, expected_manifest_sha256=digest)
        finally:
            sys.base_prefix, sys._base_executable = saved
        if checked != result:
            raise RuntimeError("reference changed during linkage inspection")
        for name, record in (
            ("elf-linkage.json", linkage), ("external-candidates.json", external),
        ):
            with (output / name).open("x", encoding="utf-8") as stream:
                json.dump(record, stream, sort_keys=True, indent=2)
        print(f"PY314_ELF_DECLARATIONS_RECORDED files={len(linkage['elf_files'])}")
        print(f"PY314_EXTERNAL_CANDIDATES_RECORDED files={len(external['candidate_files'])}")
    print(f"PY314_REFERENCE_{sys.argv[1].upper()}_PASS files={len(files)} sha256={digest}")
    print(
        "Hosted reference stability only; "
        "interpreter provenance and activation remain unapproved."
    )


if __name__ == "__main__":
    main()
