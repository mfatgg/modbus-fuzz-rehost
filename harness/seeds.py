"""Write one well-formed Modbus TCP request per function code as fuzzer seeds."""

from __future__ import annotations

import shutil
import struct
import sys
from pathlib import Path


def adu(pdu: bytes, unit: int = 1, tid: int = 1) -> bytes:
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def seeds() -> dict[str, bytes]:
    b = struct.pack
    return {
        "read_coils": adu(b(">BHH", 1, 0, 8)),
        "read_inputs": adu(b(">BHH", 2, 0, 8)),
        "read_holding": adu(b(">BHH", 3, 0, 4)),
        "read_input_regs": adu(b(">BHH", 4, 0, 4)),
        "write_coil": adu(b(">BHH", 5, 1, 0xFF00)),
        "write_register": adu(b(">BHH", 6, 1, 0x1234)),
        "write_coils": adu(b(">BHHBB", 15, 0, 8, 1, 0x55)),
        "write_registers": adu(b(">BHHBHH", 16, 0, 2, 4, 1, 2)),
        "read_file": adu(b(">BBBHHH", 20, 7, 6, 1, 0, 2)),
        "write_file": adu(b(">BBBHHHHH", 21, 11, 6, 1, 0, 2, 3, 4)),
        "read_write_registers": adu(b(">BHHHHBH", 23, 0, 2, 0, 1, 2, 9)),
        "device_id": adu(b(">BBBB", 43, 14, 1, 0)),
    }


def session() -> bytes:
    """All requests over one connection, so state can carry between them."""
    return b"".join(seeds().values())


def main(out: Path, with_session: bool = False) -> None:
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    files = seeds() | ({"session": session()} if with_session else {})
    for name, data in files.items():
        (out / name).write_bytes(data)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
