# Fuzz a Modbus TCP server without the device. See README.md.
NM_URL   := https://github.com/debevv/nanoMODBUS
AFL_URL  := https://github.com/AFLplusplus/AFLplusplus
AFL_TAG  := v5.05c
# Pinned commits: v1.23.0 (public CVEs, fixed later) and v1.24.1 (current).
NM_known   := 91d6782
NM_current := 91b5ebc
NM_planted := 91b5ebc

CROSS  ?= riscv64-elf-
CC     := $(CROSS)gcc
ARCH   := -march=rv32imc -mabi=ilp32
CFLAGS := $(ARCH) -O2 -g -ffreestanding -fno-builtin -Wall -Wextra -Werror \
          -Ifirmware -DNMBS_STRERROR_DISABLED -DNMBS_CLIENT_DISABLED
HOST_CC := clang
PYTHON  := .venv/bin/python
NM_DIR  := third_party/nanoMODBUS
AFL     := third_party/AFLplusplus/afl-fuzz
UCAFL   := third_party/AFLplusplus/unicorn_mode/unicornafl
VARIANTS := known current planted
SECONDS ?= 600
TRIALS  ?= 3
JOBS    ?= 6

.PHONY: all deps fw test campaign baseline clean
all: deps fw test

deps: $(PYTHON) $(AFL) $(NM_DIR)/.git

# unicornafl comes from the commit AFL++ pins: the release on PyPI (2.1.0)
# segfaults with every Unicorn version we tried. Needs cargo and cmake.
$(PYTHON): requirements.txt $(AFL)
	uv venv -q --allow-existing -p 3.12 .venv
	git -C third_party/AFLplusplus submodule update --init --depth 1 unicorn_mode/unicornafl
	uv pip install -q -p $(PYTHON) -r requirements.txt ./$(UCAFL)
	touch $(PYTHON)

$(AFL):
	git clone -q --depth 1 -b $(AFL_TAG) $(AFL_URL) $(@D)
	$(MAKE) -C $(@D) afl-fuzz NO_PYTHON=1

$(NM_DIR)/.git:
	git clone -q $(NM_URL) $(NM_DIR)

# One source tree per variant, exported from the pinned commit.
build/%/src/nanomodbus.c: | $(NM_DIR)/.git
	mkdir -p $(@D)
	git -C $(NM_DIR) show $(NM_$*):nanomodbus.c > $@
	git -C $(NM_DIR) show $(NM_$*):nanomodbus.h > $(@D)/nanomodbus.h

build/planted/fw.elf: CFLAGS += -DPLANT
build/%/fw.elf: build/%/src/nanomodbus.c firmware/*.[chS] firmware/link.ld
	$(CC) $(CFLAGS) -Ibuild/$*/src -nostdlib -T firmware/link.ld -Wl,--build-id=none \
	    firmware/start.S firmware/main.c firmware/app.c firmware/libc.c $< -lgcc -o $@

build/%/fw.bin: build/%/fw.elf
	$(CROSS)objcopy -O binary $< $@

fw: $(VARIANTS:%=build/%/fw.bin)

HOST_FLAGS := -g -O1 -fsanitize=fuzzer,address \
              -DNMBS_STRERROR_DISABLED -DNMBS_CLIENT_DISABLED -Ifirmware
build/planted/host: HOST_FLAGS += -DPLANT
build/%/host: build/%/src/nanomodbus.c firmware/app.c firmware/app.h host/libfuzz.c
	$(HOST_CC) $(HOST_FLAGS) -Ibuild/$*/src host/libfuzz.c firmware/app.c $< -o $@

# Request-level mutator for AFL++ and, built in, for libFuzzer.
build/adu_mutator.so: mutator/adu.c
	mkdir -p $(@D)
	$(HOST_CC) -O2 -g -Wall -Wextra -Werror -shared -fPIC $< -o $@

build/planted/host-adu: build/planted/src/nanomodbus.c firmware/app.c firmware/app.h host/libfuzz.c mutator/adu.c
	$(HOST_CC) $(HOST_FLAGS) -DPLANT -DADU_MUTATOR -Ibuild/planted/src host/libfuzz.c mutator/adu.c \
	    firmware/app.c $< -o $@

test: deps fw build/adu_mutator.so build/known/host
	$(PYTHON) -m pytest -q tests

# Every fuzzing run is memory-capped by harness/campaign.py.
campaign: deps fw $(VARIANTS:%=build/%/host) build/planted/host-adu build/adu_mutator.so
	$(PYTHON) harness/campaign.py --seconds $(SECONDS) --trials $(TRIALS) --jobs $(JOBS)
	$(PYTHON) harness/campaign.py --seconds $(SECONDS) --trials $(TRIALS) --jobs $(JOBS) \
	    --tuned --name tuned
	$(PYTHON) harness/campaign.py --seconds $(SECONDS) --trials $(TRIALS) --jobs $(JOBS) \
	    --tuned --mutator --variants planted --name stateful

clean:
	rm -rf build

.SECONDARY:
