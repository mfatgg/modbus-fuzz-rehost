#include <string.h>

#include "app.h"

#define N_REGS 128
#define N_COILS 256

/* Own sections so the linker script can put a redzone behind each of them. */
nmbs_t nmbs __attribute__((section(".bss.nmbs")));
static uint16_t regs[N_REGS] __attribute__((section(".bss.regs")));
static nmbs_bitfield coils;

static const uint8_t* rx;
static uint32_t rx_len;
static uint32_t rx_pos;

#ifdef PLANT
static uint8_t unlocked;
typedef void (*maint_fn)(void);
static void maint_noop(void) {}
#endif

static int in_range(uint16_t address, uint16_t quantity, uint32_t size) {
    return (uint32_t) address + quantity <= size;
}

__attribute__((noinline)) int32_t platform_read(uint8_t* buf, uint16_t count, int32_t timeout_ms, void* arg) {
    (void) timeout_ms;
    (void) arg;
    uint32_t left = rx_len - rx_pos;
    uint32_t n = count < left ? count : left;
    memcpy(buf, rx + rx_pos, n);
    rx_pos += n;
    return (int32_t) n; /* a short read is a timeout for nanoMODBUS */
}

static int32_t platform_write(const uint8_t* buf, uint16_t count, int32_t timeout_ms, void* arg) {
    (void) buf;
    (void) timeout_ms;
    (void) arg;
    return count;
}

static nmbs_error read_coils(uint16_t address, uint16_t quantity, nmbs_bitfield out, uint8_t unit_id, void* arg) {
    (void) unit_id;
    (void) arg;
    if (!in_range(address, quantity, N_COILS))
        return NMBS_EXCEPTION_ILLEGAL_DATA_ADDRESS;
    for (uint16_t i = 0; i < quantity; i++)
        nmbs_bitfield_write(out, i, nmbs_bitfield_read(coils, address + i));
    return NMBS_ERROR_NONE;
}

static nmbs_error write_coils(uint16_t address, uint16_t quantity, const nmbs_bitfield in, uint8_t unit_id,
                              void* arg) {
    (void) unit_id;
    (void) arg;
    if (!in_range(address, quantity, N_COILS))
        return NMBS_EXCEPTION_ILLEGAL_DATA_ADDRESS;
    for (uint16_t i = 0; i < quantity; i++)
        nmbs_bitfield_write(coils, address + i, nmbs_bitfield_read(in, i));
    return NMBS_ERROR_NONE;
}

static nmbs_error write_coil(uint16_t address, bool value, uint8_t unit_id, void* arg) {
    (void) unit_id;
    (void) arg;
    if (address >= N_COILS)
        return NMBS_EXCEPTION_ILLEGAL_DATA_ADDRESS;
    nmbs_bitfield_write(coils, address, value);
#ifdef PLANT
    if (address == 7 && value)
        unlocked = 1; /* first half of planted bug 3 */
#endif
    return NMBS_ERROR_NONE;
}

static nmbs_error read_registers(uint16_t address, uint16_t quantity, uint16_t* out, uint8_t unit_id, void* arg) {
    (void) unit_id;
    (void) arg;
    if (!in_range(address, quantity, N_REGS))
        return NMBS_EXCEPTION_ILLEGAL_DATA_ADDRESS;
    memcpy(out, &regs[address], quantity * sizeof(uint16_t));
    return NMBS_ERROR_NONE;
}

static nmbs_error write_registers(uint16_t address, uint16_t quantity, const uint16_t* in, uint8_t unit_id,
                                  void* arg) {
    (void) unit_id;
    (void) arg;
#ifdef PLANT
    /* planted bug 1: off-by-one, one register past the bank */
    if (!in_range(address, quantity, N_REGS + 1))
        return NMBS_EXCEPTION_ILLEGAL_DATA_ADDRESS;
#else
    if (!in_range(address, quantity, N_REGS))
        return NMBS_EXCEPTION_ILLEGAL_DATA_ADDRESS;
#endif
    for (uint16_t i = 0; i < quantity; i++)
        regs[address + i] = in[i];
    return NMBS_ERROR_NONE;
}

static nmbs_error write_register(uint16_t address, uint16_t value, uint8_t unit_id, void* arg) {
    (void) unit_id;
    (void) arg;
    if (address >= N_REGS)
        return NMBS_EXCEPTION_ILLEGAL_DATA_ADDRESS;
    regs[address] = value;
#ifdef PLANT
    /* planted bug 2: a "vendor command" behind a magic value writes to a bad address */
    if (address == 0x42) {
        if ((value >> 8) == 0xA5) {
            if ((value & 0xFF) == 0x5A)
                *(volatile uint32_t*) (uintptr_t) 0xDEAD0000u = value;
        }
    }
#endif
    return NMBS_ERROR_NONE;
}

static nmbs_error read_file(uint16_t file, uint16_t record, uint16_t* out, uint16_t count, uint8_t unit_id,
                            void* arg) {
    (void) unit_id;
    (void) arg;
#ifdef PLANT
    /* planted bug 3 (two requests): after unlocking, file 9 calls through a table
     * with 16 valid entries and an 8-bit index */
    if (unlocked && file == 9) {
        static const maint_fn table[16] = {maint_noop, maint_noop, maint_noop, maint_noop, maint_noop, maint_noop,
                                           maint_noop, maint_noop, maint_noop, maint_noop, maint_noop, maint_noop,
                                           maint_noop, maint_noop, maint_noop, maint_noop};
        uint32_t i = record & 0xFF;
        maint_fn fn = i < 16 ? table[i] : (maint_fn) (uintptr_t) (0xBAD00000u + 4 * i);
        fn();
    }
#endif
    for (uint16_t i = 0; i < count; i++)
        out[i] = (uint16_t) (file + record + i);
    return NMBS_ERROR_NONE;
}

static nmbs_error write_file(uint16_t file, uint16_t record, const uint16_t* in, uint16_t count, uint8_t unit_id,
                             void* arg) {
    (void) file;
    (void) record;
    (void) unit_id;
    (void) arg;
    uint16_t sum = 0;
    for (uint16_t i = 0; i < count; i++)
        sum = (uint16_t) (sum + in[i]);
    regs[0] = sum;
    return NMBS_ERROR_NONE;
}

static nmbs_error device_id(uint8_t object_id, char buffer[NMBS_DEVICE_IDENTIFICATION_STRING_LENGTH]) {
    static const char* const names[] = {"Acme", "FUZZ-1", "1.0"};
    strncpy(buffer, object_id < 3 ? names[object_id] : "extended", NMBS_DEVICE_IDENTIFICATION_STRING_LENGTH);
    return NMBS_ERROR_NONE;
}

static nmbs_error device_id_map(nmbs_bitfield_256 map) {
    nmbs_bitfield_set(map, 0);
    nmbs_bitfield_set(map, 1);
    nmbs_bitfield_set(map, 2);
    nmbs_bitfield_set(map, 0x80);
    return NMBS_ERROR_NONE;
}

void app_reset(void) {
    memset(regs, 0, sizeof(regs));
    memset(coils, 0, sizeof(coils));
#ifdef PLANT
    unlocked = 0;
#endif

    nmbs_platform_conf conf;
    nmbs_platform_conf_create(&conf);
    conf.transport = NMBS_TRANSPORT_TCP;
    conf.read = platform_read;
    conf.write = platform_write;

    nmbs_callbacks cb;
    nmbs_callbacks_create(&cb);
    cb.read_coils = read_coils;
    cb.read_discrete_inputs = read_coils;
    cb.read_holding_registers = read_registers;
    cb.read_input_registers = read_registers;
    cb.write_single_coil = write_coil;
    cb.write_single_register = write_register;
    cb.write_multiple_coils = write_coils;
    cb.write_multiple_registers = write_registers;
    cb.read_file_record = read_file;
    cb.write_file_record = write_file;
    cb.read_device_identification = device_id;
    cb.read_device_identification_map = device_id_map;

    nmbs_server_create(&nmbs, 0, &conf, &cb);
}

void app_serve(const uint8_t* data, uint32_t len) {
    rx = data;
    rx_len = len;
    rx_pos = 0;
    while (rx_pos < rx_len) {
        if (nmbs_server_poll(&nmbs) != NMBS_ERROR_NONE)
            break;
    }
}
