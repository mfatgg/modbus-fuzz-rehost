/* Firmware entry. The emulator boots to fuzz_ready, writes one input into
 * fuzz_data/fuzz_len and runs to fuzz_done. */
#include "app.h"

#define FUZZ_MAX 1024

uint8_t fuzz_data[FUZZ_MAX];
volatile uint32_t fuzz_len;

/* Layout facts the harness needs, so it does not have to guess them. */
const uint32_t layout_buf_off = offsetof(nmbs_t, msg.buf);
const uint32_t layout_buf_size = sizeof(((nmbs_t*) 0)->msg.buf);
const uint32_t layout_idx_off = offsetof(nmbs_t, msg.buf_idx);
const uint32_t layout_fc_off = offsetof(nmbs_t, msg.fc);

__attribute__((noinline)) void fuzz_done(void) {
    for (;;) {
    }
}

__attribute__((noinline)) static void serve(void) {
    app_serve(fuzz_data, fuzz_len);
    fuzz_done();
}

/* noinline and a real symbol: the emulator stops here once per boot. */
__attribute__((noinline)) void fuzz_ready(void) {
    __asm__ volatile("");
    serve();
}

int main(void) {
    app_reset();
    fuzz_ready();
    return 0;
}
