"""Read-only ELF dependency declarations; not resolved loader trust evidence."""
from __future__ import annotations

import re

from remote_mcp_commander.runtime_lock import RuntimeLockError

_INTERPRETER = re.compile(r"^\s*\[Requesting program interpreter: ([^\]\r\n]+)\]\s*$")
_DYNAMIC = re.compile(
    r"^\s*0x[0-9a-fA-F]+\s+\((NEEDED|RPATH|RUNPATH)\)"
    r"\s+.*?:\s*\[([^\]\r\n]*)\]\s*$"
)
_LIBRARY = re.compile(r"[A-Za-z0-9_.+~-]{1,255}")


def parse_elf_linkage(output: str) -> dict:
    """Parse C-locale GNU readelf -W -l -d output, without resolving or loading ELF files."""
    if not isinstance(output, str) or len(output) > 1024 * 1024:
        raise RuntimeLockError("ELF linkage metadata bound exceeded")
    interpreter = None
    needed = set()
    paths = {}
    for line in output.splitlines():
        if "Requesting program interpreter:" in line:
            match = _INTERPRETER.fullmatch(line)
            if match is None or interpreter is not None:
                raise RuntimeLockError("invalid or duplicate ELF interpreter declaration")
            interpreter = match[1]
            if (
                not interpreter.startswith("/") or len(interpreter) > 1024
                or any(part in {"", ".", ".."} for part in interpreter[1:].split("/"))
                or any(ord(char) < 33 or ord(char) >= 127 for char in interpreter)
            ):
                raise RuntimeLockError("unsupported ELF interpreter path")
        elif any(f"({tag})" in line for tag in ("NEEDED", "RPATH", "RUNPATH")):
            match = _DYNAMIC.fullmatch(line)
            if match is None:
                raise RuntimeLockError("invalid ELF dynamic declaration")
            tag, value = match.groups()
            if tag == "NEEDED":
                if not _LIBRARY.fullmatch(value) or value in {".", ".."} or value in needed:
                    raise RuntimeLockError("unsupported or duplicate ELF dependency")
                needed.add(value)
                if len(needed) > 512:
                    raise RuntimeLockError("ELF dependency bound exceeded")
            else:
                if tag in paths or len(value) > 4096:
                    raise RuntimeLockError("invalid or duplicate ELF search path declaration")
                paths[tag] = value
    return {
        "interpreter": interpreter,
        "needed": sorted(needed),
        "rpath": paths.get("RPATH"),
        "runpath": paths.get("RUNPATH"),
        "external_dependency_trust_verified": False,
        "interpreter_provenance": False,
    }


def parse_ldconfig_candidates(output: str, *, libraries: list[str]) -> dict[str, list[str]]:
    """Return cache candidates, not the dynamic loader's actual resolution."""
    if not isinstance(output, str) or len(output) > 2 * 1024**2:
        raise RuntimeLockError("loader cache metadata bound exceeded")
    if len(libraries) > 512 or any(
        not isinstance(name, str) or not _LIBRARY.fullmatch(name)
        or name in {".", ".."} for name in libraries
    ):
        raise RuntimeLockError("invalid requested library names")
    matches = {name: set() for name in libraries}
    count = 0
    for line in output.splitlines():
        if "=>" not in line:
            continue
        declaration, path = (part.strip() for part in line.split("=>", 1))
        name = declaration.split(" ", 1)[0]
        if name not in matches:
            continue
        if (
            not path.startswith("/") or len(path) > 1024
            or any(part in {"", ".", ".."} for part in path[1:].split("/"))
            or any(ord(char) < 33 or ord(char) >= 127 for char in path)
        ):
            raise RuntimeLockError("unsupported loader cache candidate path")
        matches[name].add(path)
        count += 1
        if count > 2048 or len(matches[name]) > 32:
            raise RuntimeLockError("loader cache candidate bound exceeded")
    return {name: sorted(paths) for name, paths in sorted(matches.items())}
