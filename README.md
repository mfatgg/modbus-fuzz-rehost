# Fuzzing a Modbus device without the device

A Modbus TCP server firmware ([nanoMODBUS](https://github.com/debevv/nanoMODBUS), MIT, plus a small application) is cross-compiled for RV32IMC, run in [Unicorn](https://www.unicorn-engine.org/) and fuzzed with [AFL++](https://github.com/AFLplusplus/AFLplusplus) in Unicorn mode. No board, no vendor binary, no network.

The question the demo answers: **what does a plain "it crashed" rehost miss, and how much do a few lines of layout-aware checks in the emulator recover?** A native libFuzzer + AddressSanitizer build of the same code is the baseline to beat.

## Prior work, and what is (not) new here

Rehosting firmware to fuzz it is well covered. Nothing below is new research.

| Work | What it does | Relation to this demo |
|---|---|---|
| [Muench et al., NDSS 2018](https://www.s3.eurecom.fr/docs/ndss18_muench.pdf) | Shows that silent corruption hides from fuzzers on embedded targets and that emulator-side heuristics detect it (no host ASan comparison) | The closest prior work: "checks beat crash-only" is their result first |
| [Para-rehosting, NDSS 2021](https://arxiv.org/abs/2107.12867) | Runs MCU code natively with AFL and ASan, including a Modbus sample; faster and finds more than on emulation | "Fuzz portable source on the host first" is established |
| [IPEA, NDSS 2024](https://www.ndss-symposium.org/wp-content/uploads/2024-116-paper.pdf) | Pointer-based checks on real MCUs catch overflows inside one object, which redzones cannot | The inside-struct blind spot is known and solved more generally |
| [HALucinator](https://www.usenix.org/conference/usenixsecurity20/presentation/clements) (2020) | Replaces HAL functions to rehost firmware, fuzzes with AFL | Same idea at a much larger scale; here the only replaced "HAL" is the transport read |
| [Fuzzware](https://github.com/fuzzware-fuzzer/fuzzware) (2022), [SAFIREFUZZ](https://github.com/pr0me/SAFIREFUZZ) (2023) | Fuzzware models unknown MMIO automatically; SAFIREFUZZ runs Cortex-M code on ARM hardware with hand-written HAL hooks, for speed | This demo needs neither |
| [Talos: "good enough" emulation](https://blog.talosintelligence.com/good-enough-emulation/) | Unicorn + AFL on the Modbus thread of a real device | Closest match in set-up, on a vendor firmware image |
| [Renode + AFL++ on Zephyr](https://www.zephyrproject.org/fuzzing-zephyr-with-afl-and-renode/) | Coverage from a full virtual platform | An alternative to Unicorn when peripherals matter |
| [liblightmodbus `test/fuzz`](https://github.com/Jacajack/liblightmodbus) | libFuzzer on the host | Why that library was not picked. nanoMODBUS has no harness or fuzzing CI in its repository, but others have reported fuzzing results in its issues and PRs ([#133](https://github.com/debevv/nanoMODBUS/issues/133), [#139](https://github.com/debevv/nanoMODBUS/pull/139), [#142](https://github.com/debevv/nanoMODBUS/issues/142)), and there is a [public host harness](https://github.com/andstr-git/nanomodbus-fuzz) |

What this demo adds is small and practical:

- **Measured, side by side:** emulator with checks, emulator without checks, host ASan; same code, same seeds, same time budget.
- **Ground truth from public CVEs**, not only from bugs we planted ourselves: [CVE-2026-54410](https://nvd.nist.gov/vuln/detail/CVE-2026-54410) and [CVE-2026-71254](https://nvd.nist.gov/vuln/detail/CVE-2026-71254) in v1.23.0, both fixed upstream since v1.24.0.
- **Cheap emulator checks, two of which see inside a struct**, where ASan has no redzone: the message cursor `msg.buf_idx` must stay within `msg.buf`, and a transport read must end inside `msg.buf`.

Read on 2027-01-01 (this table was first written from search results only): in full, the Muench, Para-rehosting, IPEA, HALucinator, Fuzzware and SAFIREFUZZ papers and the Talos article; the CVE records with their references; the nanoMODBUS issues that mention fuzzing or overflows (excerpts). Not read: three paywalled Modbus fuzzing papers (Ilgner and Fujdiak, IEEE 9896405; MTF, ETFA 2015; Polar, ACM TECS) and one blog post behind a bot check. This is not a systematic review.

## How it works

```
AFL++ ──input──> harness/fuzz.py ──> Unicorn (RV32IMC)
                                       boot once to fuzz_ready, snapshot
                                       per input: restore, write fuzz_data, run to fuzz_done
                                       checks: CPU fault | redzones | cursor | read bound
```

- [firmware/app.c](firmware/app.c): register and coil bank, file records, device identification; the transport reads from a RAM buffer. One input is the byte stream of one TCP connection, so several requests can build up state.
- [firmware/link.ld](firmware/link.ld): read-only code, stack at the bottom of RAM, redzones behind the server struct and the register bank.
- [harness/emu.py](harness/emu.py): the checks. Offsets inside `nmbs_t` come from constants compiled into the firmware.
- [harness/classify.py](harness/classify.py): names the bug behind a failing input.

Three builds:

| Build | nanoMODBUS | Purpose |
|---|---|---|
| `known` | v1.23.0 (`91d6782`) | two published, fixed CVEs as ground truth |
| `planted` | v1.24.1 (`91b5ebc`) + `-DPLANT` | three bugs of our own in the application |
| `current` | v1.24.1 | search; findings are withheld from `results/` until reported upstream |

Planted bugs (all in `app.c`):

1. Off-by-one in the register write range check (silent: corrupts the next variable).
2. A write of `0xA55A` to register `0x42` writes to an unmapped address.
3. Two requests: set coil 7, then read file 9 with a record number above 15, which calls through a bad pointer.

## Run it

Needs: Linux with a systemd user session (memory caps), `git`, `make`, `uv`, `cargo`, `cmake`, a C compiler, `clang` with libFuzzer, and a bare-metal RISC-V GCC (`riscv64-elf-gcc`; override with `CROSS=riscv64-unknown-elf-`). The first `make` downloads AFL++, unicornafl and nanoMODBUS at pinned versions and builds them (a few minutes).

```bash
make
```

```bash
make campaign
```

`make` builds everything and runs the tests. `make campaign` runs the three steps below (57 runs of 10 minutes, 6 at a time by default, `JOBS=8` here; about 75–100 minutes) and rewrites the tables in `results/`. `make campaign SECONDS=20 TRIALS=1` gives a quick look. Crash inputs stay in `build/runs/`.

## Results

Measured 2026-12-31 on one Linux PC (16 threads), 8 runs in parallel, 10 minutes and at most 2 GB per run, 3 trials each. "3/3, 0.2 s" means found in every trial, median 0.2 s. Raw data: [results/](results/).

**emu+checks** = Unicorn with the three layout-aware checks; **emu** = crash-only; **host** = libFuzzer + ASan.

Speed: emu+checks about 4,500–6,800 runs/s, emu 6,400–8,300, host 120,000–210,000 (roughly 20–35 times faster).

### Step 1: plain (one seed per function code)

| Bug | emu+checks | emu | host |
|---|---|---|---|
| CVE-2026-54410 (v1.23.0) | 3/3, 0.2 s | – | 3/3, 120 s |
| CVE-2026-71254 (v1.23.0) | 2/3, 267 s | 3/3, 273 s | 3/3, 194 s |
| planted 1, silent off-by-one | 3/3, 16 s | – | 3/3, 2 s |
| planted 2, magic value | – | – | 3/3, 140 s |
| planted 3, two requests | – | – | 3/3, 101 s |

emu+checks also found an overrun in the write-file-record handler (FC 0x15) of v1.23.0 in 3/3 trials (7 s). Its inputs run clean on v1.24.1; upstream commit `4d35f38` fixes a bug in that handler.

### Step 2: plus a session seed and a dictionary

The session seed is all twelve requests in one connection. The dictionary is extracted from the firmware's compare constants ([harness/dictionary.py](harness/dictionary.py)).

| Bug | emu+checks | emu | host |
|---|---|---|---|
| CVE-2026-54410 | 3/3, 0.2 s | – | 2/3, 23 s |
| CVE-2026-71254 | 3/3, 48 s | 2/3, 110 s | 3/3, 198 s |
| planted 1 | 3/3, 20 s | – | 3/3, 1 s |
| planted 2 | 3/3, 366 s | 2/3, 294 s | 3/3, 6 s |
| planted 3 | 1/3, 98 s | 1/3, 148 s | 3/3, 152 s |

### Step 3: plus a request-level mutator (planted build only)

[mutator/adu.c](mutator/adu.c) splices whole Modbus requests between inputs; AFL++ and libFuzzer use the same code.

| Bug | emu+checks | emu | host |
|---|---|---|---|
| planted 1 | 3/3, 22 s | – | 3/3, 1 s |
| planted 2 | – | 2/3, 228 s | 3/3, 18 s |
| planted 3 | – | 1/3, 414 s | 3/3, 8 s |

### Current release (v1.24.1)

Nothing found, by emu+checks or host, in steps 1 and 2 (12 runs of 10 minutes). That says nothing beyond this budget and this application.

## What the numbers say

1. **The host fuzzer wins overall.** It found all five target bugs; the emulator never found all of them in one step. The exception in speed is CVE-2026-54410 (emulator checks 0.2 s, host 23–120 s). With portable source code, start on the host.
2. **A crash-only rehost is blind to silent corruption.** It never found CVE-2026-54410 or planted bug 1. The checks found both in every trial.
3. **ASan has a blind spot inside a struct.** The one-request input for CVE-2026-54410 writes one byte past `msg.buf` into `msg.buf_idx` and runs clean under ASan (tested). The host fuzzer still found the CVE, through inputs where later bytes push the broken cursor out of the struct.
4. **The compiler removes the fuzzer's stepping stones.** GCC merged the nested byte checks of planted bug 2 into one 16-bit compare. The extracted dictionary brought emu+checks from 0/3 to 3/3.
5. **The mutator did not help the emulator.** It helped libFuzzer on bug 3 (152 s to 8 s). In AFL++ it did no better than without it; with 3 trials, differences like these are noise-prone.

**Compare coverage did not help (checked 2027-01-01).** unicornafl has CompCov (`UNICORN_AFL_CMPCOV=1`), the usual answer to merged comparisons. A rerun with it (18 runs of 10 minutes) still missed planted bug 2. Its hook listens for subtraction operations, and a hook count on this RV32 firmware saw none: a RISC-V compare-and-branch does not subtract. CmpLog uses the same hooks (from the source, not run). Not tested on Cortex-M.

## Three harness mistakes worth knowing about

- **unicornafl 2.1.0 from PyPI segfaults** with every Unicorn version tried (2.0.1.post1, 2.1.0, 2.1.1, 2.1.4). The Makefile builds the commit AFL++ 5.05c pins.
- **A fork per input gave 33 runs/s.** Persistent mode with a snapshot restore gave about 5,800.
- **libFuzzer silently lost crashes.** After a call through a wild pointer, ASan's stack unwinder segfaulted and no input was saved, so planted bug 3 looked unfound by the host. `ASAN_OPTIONS=fast_unwind_on_fatal=1` fixes it. The numbers above are with the fix.

## Limits

- **Not a vendor firmware.** Source is available and the peripherals are trivial. Real devices add an RTOS, a network stack, interrupts and unknown MMIO, which is where the hard work is.
- **The checks need the source** (struct offsets, the linker script). On a stripped binary these addresses have to be found by reverse engineering first.
- **One byte stream per connection.** Timing, partial TCP segments beyond "short read", several clients and RTU framing with CRC are not explored.
- **RISC-V, not Cortex-M**, so alignment and fault behaviour differ from a typical Modbus device.
- **The host baseline is faster.** If the code is portable and you have the source, fuzz it on the host first. The emulator is for the cases where you only have the target binary, or where target behaviour matters.
- **Seeds, dictionary and mutator change the outcome** (see the three steps). Each was added after seeing what was missed, so steps 2 and 3 are not blind tests.
- **Small sample:** 3 trials of 10 minutes on one laptop-class machine; "not found" means "not found in that budget".

## Licences

The code in this repository is MIT ([LICENSE](LICENSE)). nanoMODBUS is MIT and AFL++ and unicornafl are Apache-2.0 (Unicorn is GPL-2.0); all are downloaded at build time and not copied into this repository.
