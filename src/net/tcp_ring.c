#include "tcp_ring.h"
#include <string.h>

static size_t tcp_ring_smaller(size_t a, size_t b) {
    return a < b ? a : b;
}

/* The place that is `offset` bytes after the first byte. The offset is at most the size of the memory. */
static size_t tcp_ring_place(const TcpRing *ring, size_t offset) {
    size_t to_end = ring->memory.size - ring->start;
    return offset < to_end ? ring->start + offset : offset - to_end;
}

TcpRing tcp_ring_empty(TcpMemory memory) {
    TcpRing ring = {{0, 0}, 0, 0};
    ring.memory = memory;
    return ring;
}

size_t tcp_ring_free(const TcpRing *ring) {
    return ring->memory.size - ring->used;
}

/* A count of 0 stops early, because memory of size 0 can have a null address. */
size_t tcp_ring_put(TcpRing *ring, const uint8_t *from, size_t size) {
    size_t count = tcp_ring_smaller(size, tcp_ring_free(ring));
    size_t place = tcp_ring_place(ring, ring->used);
    size_t before_end = tcp_ring_smaller(count, ring->memory.size - place);
    if (count == 0) return 0;
    memcpy(ring->memory.bytes + place, from, before_end);
    memcpy(ring->memory.bytes, from + before_end, count - before_end);
    ring->used += count;
    return count;
}

void tcp_ring_copy(const TcpRing *ring, size_t offset, uint8_t *to, size_t size) {
    size_t place = tcp_ring_place(ring, offset);
    size_t before_end = tcp_ring_smaller(size, ring->memory.size - place);
    if (size == 0) return;
    memcpy(to, ring->memory.bytes + place, before_end);
    memcpy(to + before_end, ring->memory.bytes, size - before_end);
}

void tcp_ring_drop(TcpRing *ring, size_t count) {
    ring->start = tcp_ring_place(ring, count);
    ring->used -= count;
}

size_t tcp_ring_take(TcpRing *ring, uint8_t *to, size_t size) {
    size_t count = tcp_ring_smaller(size, ring->used);
    tcp_ring_copy(ring, 0, to, count);
    tcp_ring_drop(ring, count);
    return count;
}
