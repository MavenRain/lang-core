#ifndef CONCLAVE_TCP_FLOW_H
#define CONCLAVE_TCP_FLOW_H

#include "tcp_segment.h"
#include <stdint.h>

/* The pure rules for the retransmission time-out (RFC 6298) and the congestion window (RFC 5681). */

typedef struct { uint64_t ns; } TcpTime;               /* A length of time. */
typedef struct { uint32_t count; } TcpBytes;
typedef struct { uint16_t bytes; } TcpSegmentSize;     /* The most data bytes in one segment. */
typedef enum { TCP_RTT_UNKNOWN, TCP_RTT_KNOWN } TcpRttKind;
typedef struct {
    TcpRttKind kind;
    TcpTime smooth, variance;                          /* Only for TCP_RTT_KNOWN. */
    TcpTime limit;                                     /* The time-out (RTO). */
} TcpRtt;
TcpRtt tcp_rtt_first(void);                            /* Unknown, limit 1 s. */
TcpRtt tcp_rtt_after_lost_syn(void);                   /* Unknown, limit 3 s. */
TcpRtt tcp_rtt_sample(TcpRtt rtt, TcpTime sample);     /* The sample is less than 2^60 ns (36 years). */
TcpRtt tcp_rtt_backoff(TcpRtt rtt, TcpTime most);      /* The limit times 2, at most `most`. */
typedef struct { TcpBytes window, threshold; } TcpCongestion;
typedef enum { TCP_LOSS_FIRST, TCP_LOSS_AGAIN } TcpLoss; /* AGAIN: a time-out sent this segment before. */
TcpCongestion tcp_congestion_first(TcpSegmentSize segment);
TcpCongestion tcp_congestion_after_lost_syn(TcpSegmentSize segment);
TcpCongestion tcp_congestion_acked(TcpCongestion old, TcpSegmentSize segment, TcpBytes acked);
TcpCongestion tcp_congestion_lost(TcpCongestion old, TcpSegmentSize segment, TcpBytes flight, TcpLoss loss);
TcpCongestion tcp_congestion_idle(TcpCongestion old, TcpSegmentSize segment);

#endif
