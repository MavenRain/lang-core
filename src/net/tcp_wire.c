#include "tcp_wire.h"
#include "wire.h"

/* The six flags of RFC 9293. The two bits above them are for ECN. */
#define TCP_FLAG_BITS 0x3fu
/* The kind and the length of an option. */
#define TCP_OPTION_HEAD 2u
#define TCP_OPTION_MSS_SIZE 4u

typedef enum {
    TCP_OPTION_END = 0, TCP_OPTION_NOP = 1, TCP_OPTION_MSS = 2
} TcpOption;

/* Checks one option that has a length. `left` counts the bytes from the option
   to the end of the header. */
static TcpWireRead tcp_wire_option(const uint8_t *at, size_t left)
{
    if (left < TCP_OPTION_HEAD) return TCP_WIRE_OPTION_CUT;
    if (at[1] < TCP_OPTION_HEAD) return TCP_WIRE_OPTION_SMALL;
    if (at[1] > left) return TCP_WIRE_OPTION_LARGE;
    if (at[0] != TCP_OPTION_MSS) return TCP_WIRE_GOOD;
    if (at[1] != TCP_OPTION_MSS_SIZE) return TCP_WIRE_MSS_LENGTH;
    return wire_get16(at + 2) ? TCP_WIRE_GOOD : TCP_WIRE_MSS_ZERO;
}

/* `*mss` changes only for an MSS option. */
static TcpWireRead tcp_wire_options(const uint8_t *option, size_t size, TcpMss *mss)
{
    size_t i = 0;
    while (i < size && option[i] != TCP_OPTION_END) {
        const uint8_t *at = option + i;
        int is_nop = at[0] == TCP_OPTION_NOP;
        TcpWireRead verdict = is_nop ? TCP_WIRE_GOOD : tcp_wire_option(at, size - i);
        if (verdict != TCP_WIRE_GOOD) return verdict;
        if (at[0] == TCP_OPTION_MSS) {
            mss->kind = TCP_MSS_PRESENT;
            mss->bytes = (uint16_t)wire_get16(at + 2);
        }
        i += is_nop ? 1 : at[1];
    }
    return TCP_WIRE_GOOD;
}

/* `mss` is the value in the options, also for a segment with no SYN. */
static TcpHeader tcp_wire_header(const uint8_t *tcp, TcpMss mss)
{
    TcpHeader header;
    header.source.number = (uint16_t)wire_get16(tcp);
    header.target.number = (uint16_t)wire_get16(tcp + 2);
    header.seq.bits = wire_get32(tcp + 4);
    header.ack.bits = wire_get32(tcp + 8);
    header.flags.bits = (uint8_t)(tcp[13] & TCP_FLAG_BITS);
    header.window.bytes = (uint16_t)wire_get16(tcp + 14);
    header.mss = mss;
    if (!(header.flags.bits & TCP_FLAG_SYN))
        header.mss.kind = TCP_MSS_ABSENT;
    return header;
}

TcpWireRead tcp_wire_read(Ipv4Address source, const uint8_t *data, size_t size,
                          TcpSegment *segment)
{
    TcpMss mss = {TCP_MSS_ABSENT, 0};
    TcpWireRead verdict;
    size_t header;
    if (size < TCP_HEADER) return TCP_WIRE_SHORT;
    if (ipv4_transport_checksum(source, link_own_ipv4(), IPV4_TCP, data, size))
        return TCP_WIRE_CHECKSUM;
    header = (size_t)(data[12] >> 4) * 4;
    if (header < TCP_HEADER) return TCP_WIRE_SMALL_OFFSET;
    if (header > size) return TCP_WIRE_LARGE_OFFSET;
    verdict = tcp_wire_options(data + TCP_HEADER, header - TCP_HEADER, &mss);
    if (verdict != TCP_WIRE_GOOD) return verdict;
    segment->header = tcp_wire_header(data, mss);
    segment->data = data + header;
    segment->size = size - header;
    return TCP_WIRE_GOOD;
}

static size_t tcp_wire_header_size(TcpMss mss)
{
    return mss.kind == TCP_MSS_PRESENT ? TCP_HEADER + TCP_OPTION_MSS_SIZE : TCP_HEADER;
}

uint8_t *tcp_wire_data(TcpMss mss)
{
    return link_payload() + IPV4_HEADER + tcp_wire_header_size(mss);
}

/* Writes the header with its option. The checksum and the urgent pointer are 0. */
static void tcp_wire_write(uint8_t *tcp, TcpHeader header)
{
    wire_put16(tcp, header.source.number);
    wire_put16(tcp + 2, header.target.number);
    wire_put32(tcp + 4, header.seq.bits);
    wire_put32(tcp + 8, header.flags.bits & TCP_FLAG_ACK ? header.ack.bits : 0);
    tcp[12] = (uint8_t)(tcp_wire_header_size(header.mss) / 4 << 4);
    tcp[13] = header.flags.bits;
    wire_put16(tcp + 14, header.window.bytes);
    wire_put32(tcp + 16, 0);
    if (header.mss.kind == TCP_MSS_PRESENT) {
        tcp[TCP_HEADER] = TCP_OPTION_MSS;
        tcp[TCP_HEADER + 1] = TCP_OPTION_MSS_SIZE;
        wire_put16(tcp + TCP_HEADER + 2, header.mss.bytes);
    }
}

void tcp_wire_send(LinkAddress hardware, Ipv4Address target, TcpHeader header, size_t size)
{
    uint8_t *tcp = link_payload() + IPV4_HEADER;
    size_t length = tcp_wire_header_size(header.mss) + size;
    tcp_wire_write(tcp, header);
    wire_put16(tcp + 16, ipv4_transport_checksum(link_own_ipv4(), target, IPV4_TCP,
                                                 tcp, length));
    ipv4_send(hardware, target, IPV4_TCP, length);
}
