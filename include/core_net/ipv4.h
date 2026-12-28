#ifndef CONCLAVE_IPV4_H
#define CONCLAVE_IPV4_H

#include "ether_link.h"

/* The size of the header that ipv4_send writes. It has no options. */
#define IPV4_HEADER 20u

typedef enum { IPV4_ICMP = 1, IPV4_TCP = 6 } Ipv4Protocol;

/* Sends one packet from the own address. The caller puts the `length` data
   bytes at link_payload() + IPV4_HEADER first. */
void ipv4_send(LinkAddress hardware, Ipv4Address target, Ipv4Protocol protocol,
               size_t length);

/* The checksum of the pseudo header (RFC 9293, 3.1) and the data. `size` is at
   most 65515, the data of the largest packet. It is 0 for data that include
   their own correct checksum. */
uint16_t ipv4_transport_checksum(Ipv4Address source, Ipv4Address target,
                                 Ipv4Protocol protocol, const uint8_t *data,
                                 size_t size);

/* The TCP code defines this function. The IPv4 code calls it for each valid
   packet with protocol 6. `hardware` sent the frame, and `data` is one segment
   with no padding. The segment is not checked. It is valid until the function
   returns. */
void tcp_receive(LinkAddress hardware, Ipv4Address source, const uint8_t *data,
                 size_t size);

#endif
