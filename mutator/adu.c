/* Request-level mutator: treats an input as a sequence of Modbus TCP requests,
 * so whole requests can be spliced between inputs. Used by AFL++ (custom
 * mutator) and libFuzzer (custom cross-over). */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ADUS 64
#define MAX_INPUT 1024

typedef struct {
    const uint8_t* data;
    size_t len;
} adu_t;

/* Split by the MBAP length field; a broken tail stays one piece. */
static size_t split(const uint8_t* data, size_t size, adu_t* out) {
    size_t n = 0;
    for (size_t pos = 0; pos < size && n < MAX_ADUS;) {
        size_t len = size - pos;
        if (len >= 6) {
            size_t framed = 6 + ((size_t) data[pos + 4] << 8 | data[pos + 5]);
            if (framed > 6 && framed < len && n + 1 < MAX_ADUS)
                len = framed;
        }
        out[n].data = data + pos;
        out[n].len = len;
        n++;
        pos += len;
    }
    return n;
}

static uint32_t next_random(uint32_t* state) {
    uint32_t x = *state ? *state : 1;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *state = x;
}

/* One of: insert a request of b into a, or drop one of a's; then change one
 * payload byte of one request by a small step. Returns the new size. */
size_t adu_splice(const uint8_t* a, size_t a_size, const uint8_t* b, size_t b_size, uint8_t* out,
                  size_t max, uint32_t seed) {
    adu_t mine[MAX_ADUS], theirs[MAX_ADUS];
    size_t n = split(a, a_size, mine);
    size_t m = split(b, b_size, theirs);
    uint32_t state = seed;
    next_random(&state);

    size_t drop = n; /* none */
    size_t at = n + 1; /* no insertion */
    adu_t extra = {0, 0};
    if (n > 1 && next_random(&state) % 4 == 0) {
        drop = next_random(&state) % n;
    }
    else if (m > 0) {
        extra = theirs[next_random(&state) % m];
        at = next_random(&state) % (n + 1);
    }

    size_t size = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i == at && size + extra.len <= max) {
            memcpy(out + size, extra.data, extra.len);
            size += extra.len;
        }
        if (i < n && i != drop && size + mine[i].len <= max) {
            memcpy(out + size, mine[i].data, mine[i].len);
            size += mine[i].len;
        }
    }

    adu_t result[MAX_ADUS];
    size_t count = split(out, size, result);
    if (count > 0 && next_random(&state) % 2 == 0) {
        adu_t pick = result[next_random(&state) % count];
        if (pick.len > 8) { /* behind the header and function code */
            size_t offset = (size_t) (pick.data - out) + 8 + next_random(&state) % (pick.len - 8);
            out[offset] = (uint8_t) (out[offset] + next_random(&state) % 33 - 16);
        }
    }
    return size;
}

/* --- AFL++ custom mutator ------------------------------------------------ */

typedef struct {
    uint32_t state;
    uint8_t out[MAX_INPUT];
} mutator_t;

void* afl_custom_init(void* afl, unsigned int seed) {
    (void) afl;
    mutator_t* mutator = calloc(1, sizeof(*mutator));
    if (mutator)
        mutator->state = seed;
    return mutator;
}

size_t afl_custom_fuzz(void* data, uint8_t* buf, size_t buf_size, uint8_t** out_buf, uint8_t* add_buf,
                       size_t add_buf_size, size_t max_size) {
    mutator_t* mutator = data;
    size_t max = max_size < MAX_INPUT ? max_size : MAX_INPUT;
    *out_buf = mutator->out;
    return adu_splice(buf, buf_size, add_buf, add_buf_size, mutator->out, max, next_random(&mutator->state));
}

void afl_custom_deinit(void* data) {
    free(data);
}
