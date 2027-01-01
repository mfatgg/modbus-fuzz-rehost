"""Run the RISC-V firmware in Unicorn and judge what one input did to it."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from unicorn import (UC_ARCH_RISCV, UC_HOOK_CODE, UC_HOOK_MEM_FETCH_UNMAPPED,
                     UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UC_MODE_RISCV32,
                     UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError)
from unicorn.riscv_const import UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_PC

FLASH = 0x80000000
RAM = 0x80100000
SIZE = 0x10000
FUZZ_MAX = 1024
INSN_LIMIT = 2_000_000


@dataclass(frozen=True)
class Image:
    code: bytes
    symbols: dict[str, int]


@dataclass(frozen=True)
class Result:
    """Outcome of one input. reason is None when nothing was wrong."""

    reason: str | None = None
    address: int = 0
    fc: int = 0

    @property
    def failed(self) -> bool:
        return self.reason is not None


def parse_nm(text: str) -> dict[str, int]:
    """Parse `nm` output into name -> address."""
    symbols = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3:
            symbols[parts[2]] = int(parts[0], 16)
    return symbols


def load_image(build_dir: Path, nm: str = "riscv64-elf-nm") -> Image:
    out = subprocess.run([nm, str(build_dir / "fw.elf")], check=True,
                         capture_output=True, text=True).stdout
    return Image((build_dir / "fw.bin").read_bytes(), parse_nm(out))


class Target:
    """The booted firmware, stopped at fuzz_ready.

    With oracles=False only what the CPU itself notices is reported (bad
    address, bad instruction, endless loop), like a plain crash-only rehost.
    """

    def __init__(self, image: Image, oracles: bool = True):
        sym = image.symbols
        self.sym = sym
        self.violation: Result | None = None

        uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        uc.mem_map(FLASH, SIZE, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_map(RAM, SIZE, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_write(FLASH, image.code)
        self.uc = uc

        def word(name: str) -> int:
            return int.from_bytes(uc.mem_read(sym[name], 4), "little")

        buf = sym["nmbs"] + word("layout_buf_off")
        self.buf_end = buf + word("layout_buf_size")
        self.buf_size = word("layout_buf_size")
        self.idx_addr = sym["nmbs"] + word("layout_idx_off")
        self.fc_addr = sym["nmbs"] + word("layout_fc_off")

        uc.hook_add(UC_HOOK_MEM_INVALID | UC_HOOK_MEM_FETCH_UNMAPPED, self._on_invalid)
        uc.emu_start(sym["_start"], sym["fuzz_ready"], count=INSN_LIMIT)
        if uc.reg_read(UC_RISCV_REG_PC) != sym["fuzz_ready"]:
            raise RuntimeError("firmware did not boot to fuzz_ready")
        # Armed only now: start.S zeroes .bss, redzones included.
        if oracles:
            uc.hook_add(UC_HOOK_MEM_WRITE, self._on_cursor,
                        begin=self.idx_addr, end=self.idx_addr + 1)
            for name in ("nmbs", "regs"):
                uc.hook_add(UC_HOOK_MEM_WRITE, self._on_redzone, name,
                            begin=sym[f"__redzone_{name}"],
                            end=sym[f"__redzone_{name}_end"] - 1)
            read = sym["platform_read"]
            uc.hook_add(UC_HOOK_CODE, self._on_read, begin=read, end=read)
        self._context = uc.context_save()
        self._ram = bytes(uc.mem_read(RAM, SIZE))

    def _fail(self, reason: str, address: int) -> None:
        if self.violation is None:
            fc = self.uc.mem_read(self.fc_addr, 1)[0]
            self.violation = Result(reason, address, fc)
        self.uc.emu_stop()

    def _on_invalid(self, uc, access, address, size, value, data) -> bool:
        self._fail("cpu fault", address)
        return False

    def _on_cursor(self, uc, access, address, size, value, data) -> None:
        if address == self.idx_addr and value & 0xFFFF > self.buf_size:
            self._fail("cursor past msg.buf", value & 0xFFFF)

    def _on_redzone(self, uc, access, address, size, value, name) -> None:
        self._fail(f"redzone write after {name}", address)

    def _on_read(self, uc, address, size, data) -> None:
        dest = uc.reg_read(UC_RISCV_REG_A0)
        count = uc.reg_read(UC_RISCV_REG_A1) & 0xFFFF
        if count and dest < self.buf_end < dest + count:
            self._fail("read past msg.buf", dest + count)

    def place(self, data: bytes) -> None:
        """Restore the boot snapshot and put the next input into the firmware."""
        self.uc.context_restore(self._context)
        self.uc.mem_write(RAM, self._ram)
        data = data[:FUZZ_MAX]
        self.violation = None
        self.uc.mem_write(self.sym["fuzz_data"], data)
        self.uc.mem_write(self.sym["fuzz_len"], len(data).to_bytes(4, "little"))

    def run(self, data: bytes) -> Result:
        """Run one input from the boot snapshot (tests and crash replay)."""
        self.place(data)
        done = self.sym["fuzz_done"]
        try:
            self.uc.emu_start(self.sym["fuzz_ready"], done, count=INSN_LIMIT)
        except UcError as error:
            return self.violation or Result(f"cpu fault: {error}",
                                            self.uc.reg_read(UC_RISCV_REG_PC))
        if self.violation:
            return self.violation
        pc = self.uc.reg_read(UC_RISCV_REG_PC)
        if pc != done:
            return Result("hang", pc)
        return Result()
