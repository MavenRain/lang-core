/* The instructions of cpu.h for an aarch64 ELF image. `make check` does not
   compile this file, and no CPU with RNDR has run it.

   TinyCC does not know the names of these registers, so each MRS is a fixed
   word. The fields are from a mirror of the Arm SysReg XML, 2026-03:
   https://kib.kiev.ua/x86docs/ARM/XML/2026-09/ (AArch64-rndr.html and
   AArch64-id_aa64isar0_el1.html). Linux sysreg.h has the same RNDR fields.
     RNDR              op0=3 op1=3 CRn=2 CRm=4 op2=0
     ID_AA64ISAR0_EL1  op0=3 op1=0 CRn=0 CRm=6 op2=0
   RNDR sets NZCV to 0000 on success and to 0100 on failure.

   At EL0, Linux must emulate the read of ID_AA64ISAR0_EL1. */
#include "cpu.h"

__asm__(".text\n"
        ".globl cpu_report\n"
        "cpu_report:\n"
        ".long 0xd5380600\n"        /* mrs x0, ID_AA64ISAR0_EL1 */
        ".long 0xd65f03c0\n"        /* ret */
        ".globl cpu_random\n"
        "cpu_random:\n"
        ".long 0xd53b2401\n"        /* mrs x1, RNDR */
        ".long 0x1a9f07e2\n"        /* cset w2, ne */
        ".long 0xf9000001\n"        /* str x1, [x0] */
        ".long 0x2a0203e0\n"        /* mov w0, w2 */
        ".long 0xd65f03c0\n");      /* ret */
