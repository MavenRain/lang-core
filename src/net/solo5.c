/* The entropy call for an image. See image.c for the other platform calls.
   The compiler and host units do not link this file. */
#include "runtime.h"
#include "cpu.h"
#include "sha3.h"
#include <string.h>

/* RNDR can fail for a short time. The Arm pages that we read give no number
   of tries, so this limit is our own choice. It applies to each word. */
#define RANDOM_TRIES 10u

/* Bits 63 to 60 of the report are zero if the CPU has no RNDR. RNDR is then
   undefined, so do not run it. There is no second source. */
int rt_entropy(unsigned char out[64])
{
    uint64_t word = 0;
    unsigned i, tries;
    int ready = cpu_report() >> 60 != 0;
    if (!ready)
        return 0;
    for (i = 0; ready && i < 64; i += sizeof word) {
        ready = 0;
        for (tries = 0; !ready && tries < RANDOM_TRIES; ++tries)
            ready = cpu_random(&word);
        memcpy(out + i, &word, sizeof word);
    }
    wipe(&word, sizeof word);
    if (!ready)
        wipe(out, 64);
    return ready;
}
