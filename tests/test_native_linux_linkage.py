"""Static ELF metadata parser tests; no target binary execution."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from remote_mcp_commander.native_linux_linkage import parse_elf_linkage
from remote_mcp_commander.runtime_lock import RuntimeLockError

_SAMPLE = """
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
 0x0000000000000001 (NEEDED)             Shared library: [libm.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
 0x000000000000001d (RUNPATH)            Library runpath: [$ORIGIN/../lib]
"""


def test_elf_declarations_do_not_assert_loader_trust():
    result = parse_elf_linkage(_SAMPLE)
    assert result == {
        "interpreter": "/lib64/ld-linux-x86-64.so.2",
        "needed": ["libc.so.6", "libm.so.6"],
        "rpath": None,
        "runpath": "$ORIGIN/../lib",
        "external_dependency_trust_verified": False,
        "interpreter_provenance": False,
    }


@pytest.mark.parametrize("text", [
    " [Requesting program interpreter: relative/ld.so]",
    " [Requesting program interpreter: /lib/../ld.so]",
    " 0x01 (NEEDED) Shared library: [../../lib.so]",
    " 0x01 (NEEDED) Shared library: []",
    " 0x01 (NEEDED) malformed",
    _SAMPLE + " 0x01 (NEEDED) Shared library: [libc.so.6]",
    _SAMPLE + " 0x1d (RUNPATH) Library runpath: [/other]",
    _SAMPLE + " [Requesting program interpreter: /lib/ld.so]",
    "x" * (1024 * 1024 + 1),
], ids=[
    "relative-interpreter", "parent-interpreter", "dependency-path", "empty-library",
    "malformed-dynamic", "duplicate-library", "duplicate-runpath",
    "duplicate-interpreter", "oversize",
])
def test_invalid_elf_declarations_rejected(text):
    with pytest.raises(RuntimeLockError):
        parse_elf_linkage(text)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux readelf fixture")
def test_actual_python_elf_declarations():
    readelf = shutil.which("readelf")
    if readelf is None:
        pytest.skip("GNU readelf unavailable")
    executable = Path(sys.executable).resolve(strict=True)
    result = subprocess.run(
        [readelf, "-W", "-l", "-d", "--", str(executable)],
        capture_output=True, text=True, check=True, timeout=15,
        env={"LC_ALL": "C", "LANG": "C"},
    )
    parsed = parse_elf_linkage(result.stdout)
    assert parsed["interpreter"]
    assert parsed["needed"]
    assert not parsed["external_dependency_trust_verified"]
