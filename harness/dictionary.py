"""Build a fuzzer dictionary from the constants the firmware compares against.

Compilers merge byte-wise checks into one wide compare, which gives edge
coverage nothing to climb. The constant is still in the binary.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

INSTRUCTION = re.compile(r"^\s*[0-9a-f]+:\s+(\S+)\s*(\S*)")
BRANCHES = {"beq", "bne", "blt", "bge", "bltu", "bgeu"}


def compare_constants(disassembly: str) -> set[int]:
    """Constants (li, or lui+addi) that reach a RISC-V branch operand.

    A linear scan, not a data-flow analysis: a few false entries do no harm.
    """
    known: dict[str, int] = {}
    found: set[int] = set()
    for line in disassembly.splitlines():
        match = INSTRUCTION.match(line)
        if not match:
            known.clear()
            continue
        op, operands = match.group(1), match.group(2).split(",")
        if op in BRANCHES:
            found.update(known[reg] for reg in operands[:2] if reg in known)
        elif op == "li":
            known[operands[0]] = int(operands[1], 0)
        elif op == "lui":
            known[operands[0]] = int(operands[1], 0) << 12
        elif op == "addi" and len(operands) == 3 and operands[1] in known:
            known[operands[0]] = known[operands[1]] + int(operands[2], 0)
        elif op[0] != "s":  # stores write no register
            known.pop(operands[0], None)
    return {value for value in found if 1 < value <= 0xFFFF}


def entries(constants: set[int]) -> str:
    """AFL++/libFuzzer dictionary; Modbus fields are big-endian."""
    lines = []
    for value in sorted(constants):
        raw = value.to_bytes(1 if value < 0x100 else 2, "big")
        lines.append(f'c{value:04x}="' + "".join(f"\\x{byte:02x}" for byte in raw) + '"')
    return "\n".join(lines) + "\n"


def write_dictionary(elf: Path, out: Path, objdump: str = "riscv64-elf-objdump") -> None:
    text = subprocess.run([objdump, "-d", "--no-show-raw-insn", str(elf)], check=True,
                          capture_output=True, text=True).stdout
    out.write_text(entries(compare_constants(text)))
