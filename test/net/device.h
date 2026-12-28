#ifndef CONCLAVE_TEST_DEVICE_H
#define CONCLAVE_TEST_DEVICE_H

/* A fake net device. Each frame goes in through solo5_net_read and comes out
   through solo5_net_write. */
#include "ether_link.h"
#include "solo5.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

#define HANDLE 7u
#define DEVICE_QUEUE 80u
#define DEVICE_FRAME 1514u
#define ARP_SIZE 42u
#define PEERS 2u
#define FUZZ_COUNT 100000u
#define COUNT(a) (sizeof (a) / sizeof *(a))

typedef struct {
    uint8_t byte[DEVICE_FRAME];
    size_t size, reported;
    solo5_result_t result;
} Arrival;

static const uint8_t own_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
static const uint8_t mac_a[6] = {0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02};
static const uint8_t new_mac_a[6] = {0x52, 0x54, 0x00, 0xcc, 0xdd, 0x02};
static const Ipv4Address own_ip = {0x0a000001u};
static const Ipv4Address peer_ip[PEERS] = {{0x0a000002u}, {0x0a000003u}};

/* From peer 0 to us: 10.0.0.2 is at mac_a. */
static const uint8_t reply_a[ARP_SIZE] = {
    0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02,
    0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02,
    0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02, 0x0a, 0x00, 0x00, 0x02,
    0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x0a, 0x00, 0x00, 0x01
};

static Arrival queue[DEVICE_QUEUE];
static uint8_t sent[DEVICE_QUEUE][DEVICE_FRAME];
static size_t sent_size[DEVICE_QUEUE];
static unsigned queued, taken, written;
static struct solo5_net_info device;
static solo5_result_t acquire_result, write_result;

/* A refusal also fills the two results. A caller must look at the return. */
solo5_result_t solo5_net_acquire(const char *name, solo5_handle_t *handle,
                                 struct solo5_net_info *info)
{
    REQUIRE(!strcmp(name, "net0"));
    *handle = HANDLE;
    *info = device;
    return acquire_result;
}

/* The buffer gets the complete frame, also when the reported length is less. */
solo5_result_t solo5_net_read(solo5_handle_t handle, uint8_t *buf, size_t size,
                              size_t *read_size)
{
    const Arrival *a = queue + taken;
    REQUIRE(handle == HANDLE && size == DEVICE_FRAME);
    if (taken == queued)
        return SOLO5_R_AGAIN;
    ++taken;
    memcpy(buf, a->byte, a->size);
    *read_size = a->reported;
    return a->result;
}

solo5_result_t solo5_net_write(solo5_handle_t handle, const uint8_t *buf,
                               size_t size)
{
    REQUIRE(handle == HANDLE && written < DEVICE_QUEUE);
    REQUIRE(size >= 60 && size <= device.mtu + SOLO5_NET_HLEN);
    memcpy(sent[written], buf, size);
    sent_size[written++] = size;
    return write_result;
}

static Instant at(uint64_t ns)
{
    Instant t;
    t.ns = ns;
    return t;
}

static LinkPeer peer(unsigned index)
{
    LinkPeer p;
    p.index = index;
    return p;
}

static LinkStart begin(solo5_result_t result, uint32_t offloads, size_t mtu,
                       size_t max_frame)
{
    queued = taken = written = 0;
    acquire_result = result;
    write_result = SOLO5_R_OK;
    memcpy(device.mac_address, own_mac, sizeof own_mac);
    device.offloads = offloads;
    device.mtu = mtu;
    device.max_frame = max_frame;
    return link_start("net0", own_ip, peer_ip, PEERS);
}

static void start(void)
{
    REQUIRE(begin(SOLO5_R_OK, 0, 1500, 1514) == LINK_READY);
}

static void arrive(const uint8_t *byte, size_t size, size_t reported,
                   solo5_result_t result)
{
    Arrival *a = queue + queued;
    REQUIRE(queued < DEVICE_QUEUE && size <= DEVICE_FRAME);
    ++queued;
    memcpy(a->byte, byte, size);
    a->size = size;
    a->reported = reported;
    a->result = result;
}

static void exact(unsigned index, const uint8_t *byte, size_t size)
{
    REQUIRE(index < written && sent_size[index] == size);
    REQUIRE(!memcmp(sent[index], byte, size));
}

static uint32_t noise = 0x5eed1234u;

static uint32_t draw(uint32_t below)
{
    noise ^= noise << 13;
    noise ^= noise >> 17;
    noise ^= noise << 5;
    return noise % below;
}

#endif
