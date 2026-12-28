#ifndef CONCLAVE_CPU_H
#define CONCLAVE_CPU_H

#include <stdint.h>

/* The two CPU reads of the image entropy source. cpu_arm64.c has the real
   instructions. A test supplies its own. */
uint64_t cpu_report(void);          /* ID_AA64ISAR0_EL1. */
int cpu_random(uint64_t *word);     /* One RNDR. Zero if it failed. */

#endif
