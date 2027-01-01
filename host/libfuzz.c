/* Baseline: the same application built natively, libFuzzer + ASan + UBSan. */
#include "app.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    app_reset();
    app_serve(data, (uint32_t) size);
    return 0;
}

#ifdef ADU_MUTATOR
/* The request-level mutator AFL++ gets, as libFuzzer's cross-over. */
size_t adu_splice(const uint8_t* a, size_t a_size, const uint8_t* b, size_t b_size, uint8_t* out,
                  size_t max, uint32_t seed);

size_t LLVMFuzzerCustomCrossOver(const uint8_t* a, size_t a_size, const uint8_t* b, size_t b_size,
                                 uint8_t* out, size_t max, unsigned int seed) {
    return adu_splice(a, a_size, b, b_size, out, max, seed);
}
#endif
