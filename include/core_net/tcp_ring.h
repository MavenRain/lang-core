#ifndef CONCLAVE_TCP_RING_H
#define CONCLAVE_TCP_RING_H

#include <stddef.h>
#include <stdint.h>

/* A ring of bytes: the data that TCP must send, or that the program must read. */

/* The memory belongs to the caller. */
typedef struct { uint8_t *bytes; size_t size; } TcpMemory;
typedef struct { TcpMemory memory; size_t start, used; } TcpRing;  /* start: the place of the first byte. */
TcpRing tcp_ring_empty(TcpMemory memory);
size_t tcp_ring_free(const TcpRing *ring);
/* Copies the bytes that fit to the end, and gives their count. */
size_t tcp_ring_put(TcpRing *ring, const uint8_t *from, size_t size);
/* Copies `size` bytes from `offset` bytes after the first one. They must be there. */
void tcp_ring_copy(const TcpRing *ring, size_t offset, uint8_t *to, size_t size);
/* Removes the first `count` bytes. They must be there. */
void tcp_ring_drop(TcpRing *ring, size_t count);
/* Moves out at most `size` bytes, and gives their count. */
size_t tcp_ring_take(TcpRing *ring, uint8_t *to, size_t size);

#endif
