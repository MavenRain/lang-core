/* The rows of the ring of bytes of TCP, and random steps against a simple model. */
#include "tcp_ring.h"
#include <stdio.h>
#include <string.h>

enum { ROOM = 64, GUARD = 8, LARGE = ROOM + GUARD, ROUNDS = 100, STEPS = 1000, MARK = 0xA5 };

typedef struct { uint8_t bytes[GUARD + ROOM + GUARD]; size_t size; } Guarded;
typedef struct { uint8_t bytes[ROOM]; size_t size, used; } Model;
typedef int (*Step)(TcpRing *ring, Model *model);

static unsigned rows, failures, steps_done, steps_over_end;
static uint32_t random_state = 2463534242u;

static void row(const char *name, size_t got, size_t want) {
    rows++;
    if (got != want) {
        failures++;
        printf("ring: %s: %lu, not %lu\n", name, (unsigned long)got, (unsigned long)want);
    }
}

static size_t smaller(size_t a, size_t b) {
    return a < b ? a : b;
}

/* A random number less than `limit`. */
static size_t draw(size_t limit) {
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state % limit;
}

static int is_marked(const uint8_t *bytes, size_t size) {
    size_t i, good = 0;
    for (i = 0; i < size; i++) good += bytes[i] == MARK;
    return good == size;
}

static TcpRing guarded_ring(Guarded *guarded, size_t size) {
    TcpMemory memory;
    memset(guarded->bytes, MARK, sizeof guarded->bytes);
    guarded->size = size;
    memory.bytes = guarded->bytes + GUARD;
    memory.size = size;
    return tcp_ring_empty(memory);
}

static int guards_are_good(const Guarded *guarded) {
    size_t end = GUARD + guarded->size;
    return is_marked(guarded->bytes, GUARD) && is_marked(guarded->bytes + end, sizeof guarded->bytes - end);
}

static size_t put_text(TcpRing *ring, const char *text) {
    return tcp_ring_put(ring, (const uint8_t *)text, strlen(text));
}

static void copy_row(const char *name, const TcpRing *ring, size_t offset, const char *want) {
    uint8_t out[LARGE];
    size_t size = strlen(want);
    memset(out, MARK, sizeof out);
    tcp_ring_copy(ring, offset, out, size);
    row(name, memcmp(out, want, size) == 0 && is_marked(out + size, sizeof out - size), 1);
}

static void take_row(const char *name, TcpRing *ring, size_t size, const char *want) {
    uint8_t out[LARGE];
    size_t count = strlen(want);
    memset(out, MARK, sizeof out);
    row(name, tcp_ring_take(ring, out, size), count);
    row(name, memcmp(out, want, count) == 0 && is_marked(out + count, sizeof out - count), 1);
}

static void size_0_rows(void) {
    TcpMemory none = {NULL, 0};
    TcpRing ring = tcp_ring_empty(none);
    row("size 0: free", tcp_ring_free(&ring), 0);
    row("size 0: put", put_text(&ring, "abc"), 0);
    copy_row("size 0: copy", &ring, 0, "");
    take_row("size 0: take", &ring, 3, "");
    tcp_ring_drop(&ring, 0);
    row("size 0: used", ring.used, 0);
}

static void size_1_rows(void) {
    Guarded guarded;
    TcpRing ring = guarded_ring(&guarded, 1);
    row("size 1: free", tcp_ring_free(&ring), 1);
    row("size 1: put 2 bytes", put_text(&ring, "ab"), 1);
    row("size 1: free when full", tcp_ring_free(&ring), 0);
    take_row("size 1: take", &ring, 2, "a");
    row("size 1: put again", put_text(&ring, "c"), 1);
    copy_row("size 1: copy", &ring, 0, "c");
    tcp_ring_drop(&ring, 1);
    row("size 1: free after the drop", tcp_ring_free(&ring), 1);
    row("size 1: guards", (size_t)guards_are_good(&guarded), 1);
}

static void size_5_rows(void) {
    Guarded guarded;
    TcpRing ring = guarded_ring(&guarded, 5);
    row("size 5: memory", ring.memory.bytes == guarded.bytes + GUARD, 1);
    row("size 5: put", put_text(&ring, "abc"), 3);
    row("size 5: free", tcp_ring_free(&ring), 2);
    row("size 5: put too large", put_text(&ring, "defg"), 2);
    row("size 5: free when full", tcp_ring_free(&ring), 0);
    row("size 5: put when full", put_text(&ring, "x"), 0);
    copy_row("size 5: copy", &ring, 1, "bcd");
    tcp_ring_drop(&ring, 3);
    row("size 5: used after the drop", ring.used, 2);
    row("size 5: put over the end", put_text(&ring, "hij"), 3);
    copy_row("size 5: copy all over the end", &ring, 0, "dehij");
    copy_row("size 5: copy over the end", &ring, 1, "ehi");
    copy_row("size 5: copy after the end", &ring, 2, "hij");
    take_row("size 5: take over the end", &ring, 4, "dehi");
    take_row("size 5: take the last byte", &ring, 4, "j");
    take_row("size 5: take from an empty ring", &ring, 1, "");
    row("size 5: put 5", put_text(&ring, "klmno"), 5);
    copy_row("size 5: copy all", &ring, 0, "klmno");
    tcp_ring_drop(&ring, 5);
    row("size 5: used after the drop of all", ring.used, 0);
    row("size 5: free after the drop of all", tcp_ring_free(&ring), 5);
    row("size 5: guards", (size_t)guards_are_good(&guarded), 1);
}

static void model_drop(Model *model, size_t count) {
    memmove(model->bytes, model->bytes + count, model->used - count);
    model->used -= count;
}

static int step_put(TcpRing *ring, Model *model) {
    uint8_t from[LARGE];
    size_t size = draw(LARGE);
    size_t want = smaller(size, model->size - model->used);
    size_t i;
    for (i = 0; i < size; i++) from[i] = (uint8_t)draw(256);
    memcpy(model->bytes + model->used, from, want);
    model->used += want;
    return tcp_ring_put(ring, from, size) == want;
}

static int step_copy(TcpRing *ring, Model *model) {
    uint8_t out[LARGE];
    size_t offset = draw(model->used + 1);
    size_t size = draw(model->used - offset + 1);
    memset(out, MARK, sizeof out);
    tcp_ring_copy(ring, offset, out, size);
    return memcmp(out, model->bytes + offset, size) == 0 && is_marked(out + size, sizeof out - size);
}

static int step_drop(TcpRing *ring, Model *model) {
    size_t count = draw(model->used + 1);
    tcp_ring_drop(ring, count);
    model_drop(model, count);
    return 1;
}

static int step_take(TcpRing *ring, Model *model) {
    uint8_t out[LARGE];
    size_t size = draw(LARGE);
    size_t want = smaller(size, model->used);
    int good;
    memset(out, MARK, sizeof out);
    good = tcp_ring_take(ring, out, size) == want;
    good = good && memcmp(out, model->bytes, want) == 0 && is_marked(out + want, sizeof out - want);
    model_drop(model, want);
    return good;
}

static int is_same(const TcpRing *ring, const Model *model) {
    uint8_t out[ROOM];
    if (ring->used != model->used || tcp_ring_free(ring) != model->size - model->used) return 0;
    tcp_ring_copy(ring, 0, out, model->used);
    return memcmp(out, model->bytes, model->used) == 0;
}

/* A round stops at its first bad step, because the next steps have no meaning. */
static size_t random_round(size_t size) {
    static const Step kinds[] = {step_put, step_copy, step_drop, step_take};
    Guarded guarded;
    TcpRing ring = guarded_ring(&guarded, size);
    Model model;
    size_t done;
    memset(&model, 0, sizeof model);
    model.size = size;
    for (done = 0; done < STEPS; done++) {
        Step step = kinds[draw(sizeof kinds / sizeof kinds[0])];
        if (!step(&ring, &model) || !is_same(&ring, &model) || !guards_are_good(&guarded)) return done;
        steps_done++;
        steps_over_end += ring.start + ring.used > size;
    }
    return done;
}

static void random_rows(void) {
    static const size_t sizes[] = {0, 1, 5};
    size_t round, good_rounds = 0;
    for (round = 0; round < ROUNDS; round++) {
        size_t size = round < 3 ? sizes[round] : draw(ROOM + 1);
        good_rounds += random_round(size) == STEPS;
    }
    row("good random rounds", good_rounds, ROUNDS);
    row("more than 1000 steps with data over the end", steps_over_end > 1000, 1);
}

int main(void) {
    size_0_rows();
    size_1_rows();
    size_5_rows();
    random_rows();
    printf("ring: %u rows, %u failed; %u good random steps, %u with data over the end\n", rows, failures, steps_done, steps_over_end);
    return failures == 0 ? 0 : 1;
}
