#include "tcp_flow.h"

#define TCP_FLOW_MS UINT64_C(1000000)
#define TCP_FLOW_SECOND UINT64_C(1000000000)
#define TCP_FLOW_MOST_BYTES UINT32_C(65535)

static uint32_t tcp_flow_smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static uint32_t tcp_flow_larger(uint32_t a, uint32_t b) {
    return a > b ? a : b;
}

static TcpRtt tcp_rtt_unknown(uint64_t seconds) {
    TcpRtt rtt = {TCP_RTT_UNKNOWN, {0}, {0}, {0}};
    rtt.limit.ns = seconds * TCP_FLOW_SECOND;
    return rtt;
}

/* RFC 6298, 2.4 and 2.5: the limit is at least 1 s and at most 60 s. */
static TcpTime tcp_rtt_bounded(TcpTime time) {
    TcpTime least = {TCP_FLOW_SECOND}, most = {60 * TCP_FLOW_SECOND};
    return time.ns < least.ns ? least : time.ns > most.ns ? most : time;
}

/* The clock step (G in the RFC) is 1 ms. */
static TcpTime tcp_rtt_limit(TcpTime smooth, TcpTime variance) {
    uint64_t margin = 4 * variance.ns;
    TcpTime limit = {smooth.ns + (margin > TCP_FLOW_MS ? margin : TCP_FLOW_MS)};
    return tcp_rtt_bounded(limit);
}

static TcpRtt tcp_rtt_known(TcpTime smooth, TcpTime variance) {
    TcpRtt rtt = {TCP_RTT_KNOWN, {0}, {0}, {0}};
    rtt.smooth = smooth;
    rtt.variance = variance;
    rtt.limit = tcp_rtt_limit(smooth, variance);
    return rtt;
}

static uint64_t tcp_rtt_distance(TcpTime a, TcpTime b) {
    return a.ns > b.ns ? a.ns - b.ns : b.ns - a.ns;
}

/* RFC 6298, 2.2. */
static TcpRtt tcp_rtt_first_sample(TcpTime sample) {
    TcpTime variance = {sample.ns / 2};
    return tcp_rtt_known(sample, variance);
}

/* RFC 6298, 2.3: the variance uses the old smooth time. */
static TcpRtt tcp_rtt_next_sample(TcpRtt rtt, TcpTime sample) {
    TcpTime variance = {(3 * rtt.variance.ns + tcp_rtt_distance(rtt.smooth, sample)) / 4};
    TcpTime smooth = {(7 * rtt.smooth.ns + sample.ns) / 8};
    return tcp_rtt_known(smooth, variance);
}

TcpRtt tcp_rtt_first(void) {
    return tcp_rtt_unknown(1);
}

/* RFC 6298, 5.7. */
TcpRtt tcp_rtt_after_lost_syn(void) {
    return tcp_rtt_unknown(3);
}

TcpRtt tcp_rtt_sample(TcpRtt rtt, TcpTime sample) {
    switch (rtt.kind) {
    case TCP_RTT_UNKNOWN: return tcp_rtt_first_sample(sample);
    case TCP_RTT_KNOWN: return tcp_rtt_next_sample(rtt, sample);
    }
    return rtt;
}

/* The comparison with the half prevents an overflow. */
TcpRtt tcp_rtt_backoff(TcpRtt rtt, TcpTime most) {
    TcpTime twice = {2 * rtt.limit.ns};
    rtt.limit = rtt.limit.ns > most.ns / 2 ? most : twice;
    return rtt;
}

static TcpCongestion tcp_congestion_of(uint32_t window, uint32_t threshold) {
    TcpCongestion congestion = {{0}, {0}};
    congestion.window.count = tcp_flow_smaller(window, TCP_FLOW_MOST_BYTES);
    congestion.threshold.count = threshold;
    return congestion;
}

/* RFC 5681, 3.1: the count of segments in the first window. */
static uint32_t tcp_congestion_first_count(TcpSegmentSize segment) {
    return segment.bytes > 2190 ? 2 : segment.bytes > 1095 ? 3 : 4;
}

TcpCongestion tcp_congestion_first(TcpSegmentSize segment) {
    return tcp_congestion_of(tcp_congestion_first_count(segment) * segment.bytes, TCP_FLOW_MOST_BYTES);
}

TcpCongestion tcp_congestion_after_lost_syn(TcpSegmentSize segment) {
    return tcp_congestion_of(segment.bytes, TCP_FLOW_MOST_BYTES);
}

/* Congestion avoidance adds approximately one segment in each round trip. A window of 0 divides as 1. */
static uint32_t tcp_congestion_share(TcpBytes window, TcpSegmentSize segment) {
    uint32_t square = (uint32_t)segment.bytes * segment.bytes;
    return tcp_flow_larger(1, square / tcp_flow_larger(1, window.count));
}

static uint32_t tcp_congestion_growth(TcpCongestion old, TcpSegmentSize segment, TcpBytes acked) {
    return old.window.count < old.threshold.count ? tcp_flow_smaller(acked.count, segment.bytes)
                                                  : tcp_congestion_share(old.window, segment);
}

TcpCongestion tcp_congestion_acked(TcpCongestion old, TcpSegmentSize segment, TcpBytes acked) {
    return acked.count == 0 ? old
                            : tcp_congestion_of(old.window.count + tcp_congestion_growth(old, segment, acked), old.threshold.count);
}

/* RFC 5681, 3.1, equation 4. */
static uint32_t tcp_congestion_threshold(TcpSegmentSize segment, TcpBytes flight) {
    return tcp_flow_larger(flight.count / 2, 2 * (uint32_t)segment.bytes);
}

TcpCongestion tcp_congestion_lost(TcpCongestion old, TcpSegmentSize segment, TcpBytes flight, TcpLoss loss) {
    switch (loss) {
    case TCP_LOSS_FIRST: return tcp_congestion_of(segment.bytes, tcp_congestion_threshold(segment, flight));
    case TCP_LOSS_AGAIN: return tcp_congestion_of(segment.bytes, old.threshold.count);
    }
    return old;
}

/* RFC 5681, 4.1. */
TcpCongestion tcp_congestion_idle(TcpCongestion old, TcpSegmentSize segment) {
    uint32_t first = tcp_congestion_first(segment).window.count;
    return tcp_congestion_of(tcp_flow_smaller(old.window.count, first), old.threshold.count);
}
