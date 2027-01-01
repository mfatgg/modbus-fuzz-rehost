"""AFL++ entry point (Unicorn mode): afl-fuzz -U ... -- python fuzz.py BUILD ORACLES @@"""

from __future__ import annotations

import sys
from pathlib import Path

import unicornafl

from emu import FUZZ_MAX, Target, load_image


# Inputs per forked child. Every input starts from the boot snapshot anyway.
PERSISTENT = 1000


def place_input(uc, data: bytes, persistent_round: int, target: Target) -> bool:
    target.place(bytes(data[:FUZZ_MAX]))
    return True


def is_crash(uc, error: int, data: bytes, persistent_round: int, target: Target) -> bool:
    return bool(error) or target.violation is not None


def main(build: Path, oracles: str, input_file: str) -> None:
    target = Target(load_image(build), oracles == "all")
    unicornafl.uc_afl_fuzz(target.uc, input_file=input_file, place_input_callback=place_input,
                           exits=[target.sym["fuzz_done"]], validate_crash_callback=is_crash,
                           always_validate=True, persistent_iters=PERSISTENT, data=target)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
