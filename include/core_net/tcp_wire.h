#ifndef CONCLAVE_TCP_WIRE_H
#define CONCLAVE_TCP_WIRE_H

#include "ipv4.h"
#include "tcp_segment.h"

/* One TCP segment as bytes. This code knows no connection. */

/* The size of a header with no options. */
#define TCP_HEADER 20u

typedef struct { uint16_t number; } TcpPort;

typedef enum {
    TCP_FLAG_FIN = 0x01, TCP_FLAG_SYN = 0x02, TCP_FLAG_RST = 0x04,
    TCP_FLAG_PSH = 0x08, TCP_FLAG_ACK = 0x10, TCP_FLAG_URG = 0x20
} TcpFlag;

typedef struct { uint8_t bits; } TcpFlags;  /* TcpFlag values. */

typedef enum { TCP_MSS_ABSENT, TCP_MSS_PRESENT } TcpMssKind;
typedef struct { TcpMssKind kind; uint16_t bytes; } TcpMss;  /* bytes: only for TCP_MSS_PRESENT */

typedef struct {
    TcpPort source, target;
    TcpSeq seq, ack;      /* ack: only with TCP_FLAG_ACK. */
    TcpFlags flags;
    TcpWindow window;
    TcpMss mss;           /* Absent in a segment with no SYN. */
} TcpHeader;

typedef struct {
    TcpHeader header;
    const uint8_t *data;  /* In the bytes that tcp_wire_read got. */
    size_t size;
} TcpSegment;

/* A segment with more than one fault gets the first one in this order. For the
   options, this is the first fault in the first option that has one. */
typedef enum {
    TCP_WIRE_GOOD,
    TCP_WIRE_SHORT,         /* Less than TCP_HEADER bytes. */
    TCP_WIRE_CHECKSUM,
    TCP_WIRE_SMALL_OFFSET,  /* The data start in the header. */
    TCP_WIRE_LARGE_OFFSET,  /* The data start after the end of the segment. */
    TCP_WIRE_OPTION_CUT,    /* The options end before the length byte. */
    TCP_WIRE_OPTION_SMALL,  /* The length is less than 2. */
    TCP_WIRE_OPTION_LARGE,  /* The length goes past the end of the options. */
    TCP_WIRE_MSS_LENGTH,    /* An MSS option with a length other than 4. */
    TCP_WIRE_MSS_ZERO
} TcpWireRead;

/* Reads one segment from `source` to the own address. `*segment` changes only
   for TCP_WIRE_GOOD. Reserved bits, the ECN bits and the urgent pointer are
   ignored. The last of two MSS options counts. */
TcpWireRead tcp_wire_read(Ipv4Address source, const uint8_t *data, size_t size,
                          TcpSegment *segment);

/* The place for the data of a segment to send. The MSS option moves it. */
uint8_t *tcp_wire_data(TcpMss mss);

/* Sends one segment from the own address. The caller puts the `size` data bytes
   at tcp_wire_data(header.mss) first. The packet with its headers must not be
   longer than link_mtu(). An ACK number with no TCP_FLAG_ACK is sent as 0. */
void tcp_wire_send(LinkAddress hardware, Ipv4Address target, TcpHeader header, size_t size);

#endif
