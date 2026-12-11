"""Record bounded diagnostic evidence from an already verified build bundle."""

import hashlib
import json
import platform
import sys
import zipfile
import zlib
from pathlib import Path

MAX_MEMBERS = 4096
MAX_BYTES = 64 * 1024 * 1024


def report(bundle: Path) -> dict:
    wheels = list(bundle.glob("*.whl"))
    if len(wheels) != 1:
        raise ValueError("expected exactly one wheel")
    wheel = wheels[0]
    if wheel.stat().st_size > MAX_BYTES:
        raise ValueError("wheel exceeds diagnostic bound")
    members = []
    with zipfile.ZipFile(wheel) as archive:
        infos = archive.infolist()
        if len(infos) > MAX_MEMBERS or sum(i.file_size for i in infos) > MAX_BYTES:
            raise ValueError("wheel members exceed diagnostic bound")
        if len({i.filename for i in infos}) != len(infos):
            raise ValueError("duplicate wheel members")
        for info in infos:
            members.append({
                "name": info.filename,
                "sha256": hashlib.sha256(archive.read(info)).hexdigest(),
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "compression": info.compress_type,
                "timestamp": info.date_time,
                "external_attr": info.external_attr,
                "internal_attr": info.internal_attr,
                "create_system": info.create_system,
                "create_version": info.create_version,
                "extract_version": info.extract_version,
                "flags": info.flag_bits,
                "extra": info.extra.hex(),
                "comment": info.comment.hex(),
                "offset": info.header_offset,
            })
        comment = archive.comment.hex()
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "zlib": zlib.ZLIB_VERSION,
        "zlib_runtime": zlib.ZLIB_RUNTIME_VERSION,
        "wheel_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        "archive_comment": comment,
        "members": members,
    }


if __name__ == "__main__":
    bundle = Path(sys.argv[1])
    result = report(bundle)
    path = bundle.parent / "wheel-report.json"
    with path.open("x") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(json.dumps({key: value for key, value in result.items() if key != "members"}))
    print(f"members: {len(result['members'])}")
