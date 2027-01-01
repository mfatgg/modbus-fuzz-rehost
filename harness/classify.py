"""Name the bug behind a failing result. Pure functions."""

from __future__ import annotations

from emu import Result

PLANTED_MAGIC = 0xDEAD0000
PLANTED_TABLE = 0xBAD00000


def classify(result: Result) -> str | None:
    if not result.failed:
        return None
    if result.address == PLANTED_MAGIC:
        return "planted-2-magic-command"
    if result.address & 0xFFF00000 == PLANTED_TABLE:
        return "planted-3-unlock-table"
    if result.reason == "redzone write after regs":
        return "planted-1-register-off-by-one"
    if result.reason == "read past msg.buf":
        return "CVE-2026-54410"
    if result.fc == 0x14:
        return "CVE-2026-71254"
    return f"other fc=0x{result.fc:02x}: {result.reason}"
