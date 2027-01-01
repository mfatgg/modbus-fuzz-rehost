/* Code is read-only for the emulator. The stack sits at the bottom of RAM, so an
 * overflow of it runs into unmapped memory. */
ENTRY(_start)
MEMORY {
    FLASH (rx) : ORIGIN = 0x80000000, LENGTH = 64K
    RAM (rw)   : ORIGIN = 0x80100000, LENGTH = 64K
}
SECTIONS {
    .text : { *(.text.start) *(.text*) *(.rodata*) *(.srodata*) } > FLASH
    .data : { *(.data*) *(.sdata*) } > RAM AT > FLASH
    ASSERT(SIZEOF(.data) == 0, "initialised data is not copied by start.S")
    .stack (NOLOAD) : { . += 16K; __stack_top = .; } > RAM
    .bss (NOLOAD) : ALIGN(4) {
        __bss_start = .;
        *(.bss.nmbs)
        __redzone_nmbs = .; . += 512; __redzone_nmbs_end = .;
        *(.bss.regs)
        __redzone_regs = .; . += 64; __redzone_regs_end = .;
        *(.bss*) *(.sbss*) *(COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > RAM
}
