#include "ipv4.h"
#include "wire.h"
#include <string.h>

#define IPV4_ICMP_HEADER 8u
#define IPV4_TTL 64u
#define IPV4_DONT_FRAGMENT 0x4000u
/* "More fragments" and the fragment offset. */
#define IPV4_FRAGMENT_BITS 0x3fffu

typedef enum { IPV4_ECHO_REPLY = 0, IPV4_ECHO_REQUEST = 8 } Ipv4IcmpType;

typedef enum {
    IPV4_SHORT, IPV4_OTHER_VERSION, IPV4_SMALL_HEADER, IPV4_SMALL_TOTAL,
    IPV4_CUT, IPV4_BAD_CHECKSUM, IPV4_IS_FRAGMENT, IPV4_OTHER_TARGET,
    IPV4_BAD_SOURCE, IPV4_OTHER_PROTOCOL, IPV4_IS_TCP, IPV4_ICMP_SHORT,
    IPV4_ICMP_CHECKSUM, IPV4_ICMP_TYPE, IPV4_ICMP_CODE, IPV4_ECHO
} Ipv4Verdict;

/* The checksum of RFC 1071 for the bytes and a sum of the words before them. It
   is 0 for bytes that include their own correct checksum. */
static unsigned ipv4_checksum_from(uint32_t sum, const uint8_t *at, size_t size)
{
    size_t i;
    sum += size & 1 ? (uint32_t)at[size - 1] << 8 : 0;
    for (i = 0; i + 1 < size; i += 2)
        sum += wire_get16(at + i);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
}

static unsigned ipv4_checksum(const uint8_t *at, size_t size)
{
    return ipv4_checksum_from(0, at, size);
}

static uint32_t ipv4_address_sum(Ipv4Address address)
{
    return (address.bits >> 16) + (address.bits & 0xffff);
}

/* An address that no other host can have as its source: RFC 1122, 3.2.1.3. */
static int ipv4_is_bad_source(Ipv4Address source)
{
    unsigned first = source.bits >> 24;
    return !first || first == 127 || first >= 224 ||
           source.bits == link_own_ipv4().bits;
}

uint16_t ipv4_transport_checksum(Ipv4Address source, Ipv4Address target,
                                 Ipv4Protocol protocol, const uint8_t *data,
                                 size_t size)
{
    uint32_t pseudo = ipv4_address_sum(source) + ipv4_address_sum(target) +
                      (uint32_t)protocol + (uint32_t)size;
    return (uint16_t)ipv4_checksum_from(pseudo, data, size);
}

void ipv4_send(LinkAddress hardware, Ipv4Address target, Ipv4Protocol protocol,
               size_t length)
{
    uint8_t *ip = link_payload();
    size_t total = IPV4_HEADER + length;
    memset(ip, 0, IPV4_HEADER);
    ip[0] = 0x45;
    wire_put16(ip + 2, (unsigned)total);
    wire_put16(ip + 6, IPV4_DONT_FRAGMENT);
    ip[8] = IPV4_TTL;
    ip[9] = (uint8_t)protocol;
    wire_put32(ip + 12, link_own_ipv4().bits);
    wire_put32(ip + 16, target.bits);
    wire_put16(ip + 10, ipv4_checksum(ip, IPV4_HEADER));
    link_send(hardware, LINK_TYPE_IPV4, total);
}

/* The reply goes to the hardware address that sent the request. Its header
   has no options, so it is never longer than the request. */
static Ipv4Verdict ipv4_icmp(LinkAddress hardware, Ipv4Address source,
                             const uint8_t *icmp, size_t length)
{
    uint8_t *reply = link_payload() + IPV4_HEADER;
    if (length < IPV4_ICMP_HEADER) return IPV4_ICMP_SHORT;
    if (ipv4_checksum(icmp, length)) return IPV4_ICMP_CHECKSUM;
    if (icmp[0] != IPV4_ECHO_REQUEST) return IPV4_ICMP_TYPE;
    if (icmp[1]) return IPV4_ICMP_CODE;
    memcpy(reply, icmp, length);
    reply[0] = IPV4_ECHO_REPLY;
    wire_put16(reply + 2, 0);
    wire_put16(reply + 2, ipv4_checksum(reply, length));
    ipv4_send(hardware, source, IPV4_ICMP, length);
    return IPV4_ECHO;
}

/* The bytes after the total length are padding of the frame. */
static Ipv4Verdict ipv4_packet(LinkAddress hardware, const uint8_t *ip, size_t size)
{
    Ipv4Address source;
    size_t header, total;
    if (size < IPV4_HEADER) return IPV4_SHORT;
    header = (size_t)(ip[0] & 15) * 4;
    total = wire_get16(ip + 2);
    source.bits = wire_get32(ip + 12);
    if (ip[0] >> 4 != 4) return IPV4_OTHER_VERSION;
    if (header < IPV4_HEADER) return IPV4_SMALL_HEADER;
    if (total < header) return IPV4_SMALL_TOTAL;
    if (total > size) return IPV4_CUT;
    if (ipv4_checksum(ip, header)) return IPV4_BAD_CHECKSUM;
    if (wire_get16(ip + 6) & IPV4_FRAGMENT_BITS) return IPV4_IS_FRAGMENT;
    if (wire_get32(ip + 16) != link_own_ipv4().bits) return IPV4_OTHER_TARGET;
    if (ipv4_is_bad_source(source)) return IPV4_BAD_SOURCE;
    if (ip[9] == IPV4_TCP) {
        tcp_receive(hardware, source, ip + header, total - header);
        return IPV4_IS_TCP;
    }
    if (ip[9] != IPV4_ICMP) return IPV4_OTHER_PROTOCOL;
    return ipv4_icmp(hardware, source, ip + header, total - header);
}

void link_receive(LinkAddress source, const uint8_t *data, size_t size)
{
    (void)ipv4_packet(source, data, size);
}
