#ifndef CONCLAVE_RUNTIME_H
#define CONCLAVE_RUNTIME_H

#include <stddef.h>
#include <stdint.h>

/* A host role uses sim.c. An image uses image.c and gets entropy from
   solo5.c. A program cannot observe the clock. It serves time-outs only. */
typedef struct { uint64_t ns; } Instant;        /* Monotonic. */
typedef struct { unsigned ms; } Wait;           /* 1 to 60000. One tick is 1 ms. */
typedef struct { unsigned index; } ChannelId;
typedef struct { uint64_t block; } BlockIndex;
typedef enum { IO_DONE, IO_AGAIN, IO_CLOSED, IO_FAULT } IoResult;

void rt_console(const char *text, size_t n);
Instant rt_now(void);
void rt_yield(Instant deadline);
IoResult rt_send(ChannelId c, const unsigned char *frame, unsigned n, Wait w);
IoResult rt_receive(ChannelId c, unsigned char *frame, unsigned cap, unsigned *n, Wait w);
IoResult rt_block_read(BlockIndex b, unsigned char *out, unsigned n);
IoResult rt_block_write(BlockIndex b, const unsigned char *in, unsigned n);
int rt_entropy(unsigned char out[64]);
void rt_exit(int status);

#endif
