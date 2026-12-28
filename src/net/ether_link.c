#include "ether_link.h"
#include <solo5.h>
#include "wire.h"
#include <string.h>

#define LINK_HEADER 14u
#define LINK_FRAME (LINK_HEADER + LINK_PAYLOAD)
/* The shortest Ethernet frame, without its check sequence. */
#define LINK_MIN_FRAME 60u
#define LINK_MIN_MTU 576u
#define LINK_ARP_SIZE 28u
#define LINK_BATCH 64u
#define LINK_ASK_NS ((uint64_t)1000000000u)
#define LINK_FRESH_NS ((uint64_t)60000000000u)

typedef enum { LINK_ASK = 1, LINK_ANSWER = 2 } LinkOperation;

typedef enum {
    LINK_NO_FRAME, LINK_RUNT, LINK_GIANT, LINK_OTHER_TARGET, LINK_GROUP_SOURCE,
    LINK_OWN_SOURCE, LINK_OTHER_TYPE, LINK_IPV4, LINK_IPV4_BROADCAST,
    LINK_ARP_SHORT, LINK_ARP_HARDWARE, LINK_ARP_PROTOCOL, LINK_ARP_HARDWARE_SIZE,
    LINK_ARP_PROTOCOL_SIZE, LINK_ARP_OPERATION, LINK_ARP_TARGET,
    LINK_ARP_SENDER, LINK_ARP_OWN_ADDRESS, LINK_ARP_PROBE, LINK_ARP_STRANGER,
    LINK_ARP_PEER
} LinkVerdict;

typedef struct {
    Ipv4Address address;
    LinkAddress hardware;
    int is_known, was_asked;
    Instant heard, asked;  /* Valid only with is_known and was_asked. */
} LinkEntry;

static struct {
    solo5_handle_t handle;
    LinkAddress hardware;
    Ipv4Address address;
    size_t mtu;
    unsigned count;
    LinkEntry entry[LINK_PEERS];
} net0;
static uint8_t link_in[LINK_FRAME], link_out[LINK_FRAME];
static const LinkAddress link_all = {{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};
static const LinkAddress link_none = {{0, 0, 0, 0, 0, 0}};

static int link_is(const uint8_t *at, LinkAddress address)
{
    return !memcmp(at, address.byte, sizeof address.byte);
}

Ipv4Address link_own_ipv4(void)
{
    return net0.address;
}

size_t link_mtu(void)
{
    return net0.mtu;
}

uint8_t *link_payload(void)
{
    return link_out + LINK_HEADER;
}

void link_send(LinkAddress target, LinkType type, size_t length)
{
    size_t size = LINK_HEADER + length;
    if (length > net0.mtu || length > LINK_PAYLOAD) return;
    memcpy(link_out, target.byte, sizeof target.byte);
    memcpy(link_out + 6, net0.hardware.byte, sizeof net0.hardware.byte);
    wire_put16(link_out + 12, type);
    if (size < LINK_MIN_FRAME) {
        memset(link_out + size, 0, LINK_MIN_FRAME - size);
        size = LINK_MIN_FRAME;
    }
    /* A frame that the device refuses is a lost frame. */
    (void)solo5_net_write(net0.handle, link_out, size);
}

static void link_send_arp(LinkOperation operation, LinkAddress frame_target,
                          LinkAddress target, Ipv4Address address)
{
    uint8_t *arp = link_payload();
    wire_put16(arp, 1);
    wire_put16(arp + 2, LINK_TYPE_IPV4);
    arp[4] = 6;
    arp[5] = 4;
    wire_put16(arp + 6, operation);
    memcpy(arp + 8, net0.hardware.byte, sizeof net0.hardware.byte);
    wire_put32(arp + 14, net0.address.bits);
    memcpy(arp + 18, target.byte, sizeof target.byte);
    wire_put32(arp + 24, address.bits);
    link_send(frame_target, LINK_TYPE_ARP, LINK_ARP_SIZE);
}

/* The table has only the peers of link_start, so a stranger cannot fill it. */
static LinkVerdict link_learn(Ipv4Address sender, LinkAddress hardware, Instant now)
{
    unsigned i;
    for (i = 0; i < net0.count; ++i) {
        LinkEntry *e = net0.entry + i;
        if (e->address.bits == sender.bits) {
            e->hardware = hardware;
            e->is_known = 1;
            e->heard = now;
            return LINK_ARP_PEER;
        }
    }
    return LINK_ARP_STRANGER;
}

static LinkVerdict link_arp(const uint8_t *frame, size_t size, Instant now)
{
    const uint8_t *arp = frame + LINK_HEADER;
    LinkAddress hardware;
    Ipv4Address sender;
    unsigned operation;
    if (size < LINK_HEADER + LINK_ARP_SIZE) return LINK_ARP_SHORT;
    operation = wire_get16(arp + 6);
    memcpy(hardware.byte, arp + 8, sizeof hardware.byte);
    sender.bits = wire_get32(arp + 14);
    if (wire_get16(arp) != 1) return LINK_ARP_HARDWARE;
    if (wire_get16(arp + 2) != LINK_TYPE_IPV4) return LINK_ARP_PROTOCOL;
    if (arp[4] != 6) return LINK_ARP_HARDWARE_SIZE;
    if (arp[5] != 4) return LINK_ARP_PROTOCOL_SIZE;
    if (operation != LINK_ASK && operation != LINK_ANSWER) return LINK_ARP_OPERATION;
    if (wire_get32(arp + 24) != net0.address.bits) return LINK_ARP_TARGET;
    if (!link_is(frame + 6, hardware)) return LINK_ARP_SENDER;
    if (sender.bits == net0.address.bits) return LINK_ARP_OWN_ADDRESS;
    if (operation == LINK_ASK) link_send_arp(LINK_ANSWER, hardware, hardware, sender);
    if (!sender.bits) return LINK_ARP_PROBE;
    return link_learn(sender, hardware, now);
}

/* A frame to all hardware addresses must not carry a packet for one host:
   RFC 1122, 3.3.6. */
static LinkVerdict link_ipv4(const uint8_t *frame, size_t size)
{
    LinkAddress source;
    if (link_is(frame, link_all)) return LINK_IPV4_BROADCAST;
    memcpy(source.byte, frame + 6, sizeof source.byte);
    link_receive(source, frame + LINK_HEADER, size - LINK_HEADER);
    return LINK_IPV4;
}

static LinkVerdict link_frame(const uint8_t *frame, size_t size, Instant now)
{
    unsigned type;
    if (size < LINK_HEADER) return LINK_RUNT;
    if (size > LINK_FRAME) return LINK_GIANT;
    if (!link_is(frame, net0.hardware) && !link_is(frame, link_all)) return LINK_OTHER_TARGET;
    if (frame[6] & 1) return LINK_GROUP_SOURCE;
    if (link_is(frame + 6, net0.hardware)) return LINK_OWN_SOURCE;
    type = wire_get16(frame + 12);
    if (type == LINK_TYPE_IPV4) return link_ipv4(frame, size);
    if (type != LINK_TYPE_ARP) return LINK_OTHER_TYPE;
    return link_arp(frame, size, now);
}

static LinkVerdict link_next(Instant now)
{
    size_t size;
    if (solo5_net_read(net0.handle, link_in, sizeof link_in, &size) != SOLO5_R_OK)
        return LINK_NO_FRAME;
    return link_frame(link_in, size, now);
}

void link_poll(Instant now)
{
    unsigned left = LINK_BATCH;
    while (left && link_next(now) != LINK_NO_FRAME)
        --left;
}

/* A `now` that is before `since` is not late. */
static int link_passed(Instant since, Instant now, uint64_t span)
{
    return now.ns >= since.ns && now.ns - since.ns >= span;
}

int link_resolve(LinkPeer peer, Instant now, LinkAddress *address)
{
    LinkEntry *e;
    if (peer.index >= net0.count) return 0;
    e = net0.entry + peer.index;
    if ((!e->is_known || link_passed(e->heard, now, LINK_FRESH_NS)) &&
        (!e->was_asked || link_passed(e->asked, now, LINK_ASK_NS))) {
        e->was_asked = 1;
        e->asked = now;
        link_send_arp(LINK_ASK, link_all, link_none, e->address);
    }
    if (e->is_known) *address = e->hardware;
    return e->is_known;
}

LinkStart link_start(const char *device, Ipv4Address own,
                     const Ipv4Address *peers, unsigned count)
{
    struct solo5_net_info info;
    unsigned i, j;
    if (count > LINK_PEERS) return LINK_MANY_PEERS;
    for (i = 0; i < count; ++i) {
        if (peers[i].bits == own.bits) return LINK_DUPLICATE_IP;
        for (j = 0; j < i; ++j)
            if (peers[i].bits == peers[j].bits) return LINK_DUPLICATE_IP;
    }
    if (solo5_net_acquire(device, &net0.handle, &info) != SOLO5_R_OK) return LINK_NO_DEVICE;
    if (info.offloads) return LINK_HAS_OFFLOADS;
    if (info.mtu < LINK_MIN_MTU) return LINK_SMALL_MTU;
    if (info.max_frame > LINK_FRAME) return LINK_LARGE_FRAME;
    memset(net0.entry, 0, sizeof net0.entry);
    memcpy(net0.hardware.byte, info.mac_address, sizeof net0.hardware.byte);
    net0.address = own;
    net0.mtu = info.mtu;
    net0.count = count;
    for (i = 0; i < count; ++i)
        net0.entry[i].address = peers[i];
    return LINK_READY;
}
