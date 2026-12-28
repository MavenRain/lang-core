#ifndef CONCLAVE_ETHER_LINK_H
#define CONCLAVE_ETHER_LINK_H

#include "runtime.h"

/* One peer for each other role: NET_ROLES - 1. */
#define LINK_PEERS 15u
/* The space at link_payload(). A device with a small MTU accepts less. */
#define LINK_PAYLOAD 1500u

typedef struct { uint8_t byte[6]; } LinkAddress;
typedef struct { uint32_t bits; } Ipv4Address;  /* Host byte order. */
typedef struct { unsigned index; } LinkPeer;    /* In the list of link_start. */

typedef enum { LINK_TYPE_IPV4 = 0x0800, LINK_TYPE_ARP = 0x0806 } LinkType;

typedef enum {
    LINK_READY,
    LINK_NO_DEVICE,     /* The acquire call failed. */
    LINK_HAS_OFFLOADS,  /* A frame can then have no valid checksum. */
    LINK_SMALL_MTU,     /* Less than 576 bytes. */
    LINK_LARGE_FRAME,   /* More than 1514 bytes. */
    LINK_MANY_PEERS,    /* More than LINK_PEERS. */
    LINK_DUPLICATE_IP   /* Two roles have the same IPv4 address. */
} LinkStart;

/* The local address and all peer addresses must be distinct.
   Call no other function before this one gives LINK_READY. */
LinkStart link_start(const char *device, Ipv4Address own,
                     const Ipv4Address *peers, unsigned count);

/* The own address that link_start got. */
Ipv4Address link_own_ipv4(void);

/* The MTU of the device: the most bytes in one IPv4 packet. */
size_t link_mtu(void);

/* Reads until the device has no frame, but at most 64 frames. */
void link_poll(Instant now);

/* The layer above defines this function. link_poll calls it for each IPv4
   frame to the own hardware address. `data` is the payload with its padding:
   at most LINK_PAYLOAD bytes, valid until the function returns. */
void link_receive(LinkAddress source, const uint8_t *data, size_t size);

/* Gives 1 and the address of the peer, or 0 and no change of `*address` if no
   address is stored. A stale address is also given. The call sends an ARP
   request when one is due. */
int link_resolve(LinkPeer peer, Instant now, LinkAddress *address);

/* The payload part of the one transmit buffer. link_poll and link_resolve
   write to this buffer too. Fill it after them, then call link_send. */
uint8_t *link_payload(void);

/* Sends `length` bytes of the payload. The device can lose the frame, and the
   caller gets no error. A payload that is longer than the MTU is lost. */
void link_send(LinkAddress target, LinkType type, size_t length);

#endif
