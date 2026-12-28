/* The rows of the time-out (RFC 6298) and of the congestion window (RFC 5681). */
#include "tcp_flow.h"
#include <stdio.h>

static unsigned rows, failures;

static void row(const char *name, uint64_t got, uint64_t want) {
    rows++;
    if (got != want) {
        failures++;
        printf("flow: %s: %llu, not %llu\n", name, (unsigned long long)got, (unsigned long long)want);
    }
}

static TcpTime ms(uint64_t count) {
    TcpTime time = {count * UINT64_C(1000000)};
    return time;
}

static TcpSegmentSize segment(uint16_t bytes) {
    TcpSegmentSize size = {bytes};
    return size;
}

static TcpBytes bytes(uint32_t count) {
    TcpBytes size = {count};
    return size;
}

static TcpCongestion congestion(uint32_t window, uint32_t threshold) {
    TcpCongestion value = {{window}, {threshold}};
    return value;
}

static void unknown_rows(const char *name, TcpRtt rtt, TcpTime limit) {
    row(name, rtt.kind == TCP_RTT_UNKNOWN, 1);
    row(name, rtt.limit.ns, limit.ns);
}

static void known_rows(const char *name, TcpRtt rtt, TcpTime smooth, TcpTime variance, TcpTime limit) {
    row(name, rtt.kind == TCP_RTT_KNOWN, 1);
    row(name, rtt.smooth.ns, smooth.ns);
    row(name, rtt.variance.ns, variance.ns);
    row(name, rtt.limit.ns, limit.ns);
}

static void congestion_rows(const char *name, TcpCongestion got, TcpCongestion want) {
    row(name, got.window.count, want.window.count);
    row(name, got.threshold.count, want.threshold.count);
}

static TcpRtt first_sample(uint64_t count) {
    return tcp_rtt_sample(tcp_rtt_first(), ms(count));
}

static void sample_rows(void) {
    TcpRtt two = first_sample(2000);
    TcpTime three_ns = {3}, one_ns = {1}, four_ns = {4};
    TcpRtt small = tcp_rtt_sample(tcp_rtt_first(), three_ns);
    unknown_rows("first limit", tcp_rtt_first(), ms(1000));
    unknown_rows("limit after a lost SYN", tcp_rtt_after_lost_syn(), ms(3000));
    known_rows("sample 100 ms", first_sample(100), ms(100), ms(50), ms(1000));
    known_rows("sample 2 s", two, ms(2000), ms(1000), ms(6000));
    known_rows("samples 2 s, 2 s", tcp_rtt_sample(two, ms(2000)), ms(2000), ms(750), ms(5000));
    known_rows("samples 2 s, 4 s", tcp_rtt_sample(two, ms(4000)), ms(2250), ms(1250), ms(7250));
    known_rows("samples 2 s, 1 s", tcp_rtt_sample(two, ms(1000)), ms(1875), ms(1000), ms(5875));
    known_rows("sample 30 s", first_sample(30000), ms(30000), ms(15000), ms(60000));
    known_rows("sample 3 ns", small, three_ns, one_ns, ms(1000));
    known_rows("samples 3 ns, 4 ns", tcp_rtt_sample(small, four_ns), three_ns, one_ns, ms(1000));
}

static void many_samples_row(void) {
    TcpRtt rtt = tcp_rtt_first();
    int count;
    for (count = 0; count < 200; count++) rtt = tcp_rtt_sample(rtt, ms(2000));
    known_rows("200 samples of 2 s", rtt, ms(2000), ms(0), ms(2001));
}

static void backoff_rows(const char *name, TcpTime most, const uint64_t *seconds, size_t count) {
    TcpRtt rtt = tcp_rtt_first();
    size_t i;
    for (i = 0; i < count; i++) {
        unknown_rows(name, rtt, ms(seconds[i] * 1000));
        rtt = tcp_rtt_backoff(rtt, most);
    }
}

static void all_backoff_rows(void) {
    static const uint64_t to_8[] = {1, 2, 4, 8, 8};
    static const uint64_t to_60[] = {1, 2, 4, 8, 16, 32, 60, 60};
    TcpRtt late = tcp_rtt_backoff(first_sample(2000), ms(60000));
    TcpRtt lost = tcp_rtt_after_lost_syn();
    backoff_rows("back-off to 8 s", ms(8000), to_8, sizeof to_8 / sizeof to_8[0]);
    backoff_rows("back-off to 60 s", ms(60000), to_60, sizeof to_60 / sizeof to_60[0]);
    known_rows("back-off after a sample", late, ms(2000), ms(1000), ms(12000));
    known_rows("sample after a back-off", tcp_rtt_sample(late, ms(2000)), ms(2000), ms(750), ms(5000));
    known_rows("sample after a lost SYN", tcp_rtt_sample(lost, ms(100)), ms(100), ms(50), ms(1000));
}

static void first_window_rows(void) {
    static const struct { uint16_t segment; uint32_t window; } want[] = {
        {536, 2144}, {1095, 4380}, {1096, 3288}, {1460, 4380}, {2190, 6570}, {2191, 4382}, {65535, 65535},
    };
    size_t i;
    for (i = 0; i < sizeof want / sizeof want[0]; i++)
        congestion_rows("first window", tcp_congestion_first(segment(want[i].segment)), congestion(want[i].window, 65535));
    congestion_rows("window after a lost SYN", tcp_congestion_after_lost_syn(segment(1460)), congestion(1460, 65535));
}

static void acked_row(const char *name, TcpCongestion old, uint16_t size, uint32_t acked, uint32_t window) {
    congestion_rows(name, tcp_congestion_acked(old, segment(size), bytes(acked)), congestion(window, old.threshold.count));
}

static void acked_rows(void) {
    acked_row("slow start, one segment", congestion(4380, 65535), 1460, 1460, 5840);
    acked_row("slow start, 100 bytes", congestion(4380, 65535), 1460, 100, 4480);
    acked_row("slow start, 5000 bytes", congestion(4380, 65535), 1460, 5000, 5840);
    acked_row("slow start, 0 bytes", congestion(4380, 65535), 1460, 0, 4380);
    acked_row("avoidance, 0 bytes", congestion(2920, 2920), 1460, 0, 2920);
    acked_row("avoidance, window 2920", congestion(2920, 2920), 1460, 1460, 3650);
    acked_row("avoidance, window 3650", congestion(3650, 2920), 1460, 1460, 4234);
    acked_row("avoidance, segment 1", congestion(100, 100), 1, 1, 101);
    acked_row("avoidance, largest segment", congestion(1, 1), 65535, 1, 65535);
    acked_row("avoidance, window 0", congestion(0, 0), 0, 1, 1);
    acked_row("slow start, window 65000", congestion(65000, 65535), 1460, 1460, 65535);
    acked_row("avoidance, window 65535", congestion(65535, 2920), 1460, 1460, 65535);
}

static void lost_row(const char *name, uint32_t flight, TcpLoss loss, uint32_t threshold) {
    TcpCongestion old = congestion(20000, 30000);
    congestion_rows(name, tcp_congestion_lost(old, segment(1460), bytes(flight), loss), congestion(1460, threshold));
}

static void lost_and_idle_rows(void) {
    lost_row("first loss, flight 10000", 10000, TCP_LOSS_FIRST, 5000);
    lost_row("first loss, flight 2000", 2000, TCP_LOSS_FIRST, 2920);
    lost_row("loss again, flight 10000", 10000, TCP_LOSS_AGAIN, 30000);
    lost_row("loss again, flight 2000", 2000, TCP_LOSS_AGAIN, 30000);
    congestion_rows("idle, window 20000", tcp_congestion_idle(congestion(20000, 5000), segment(1460)), congestion(4380, 5000));
    congestion_rows("idle, window 1460", tcp_congestion_idle(congestion(1460, 5000), segment(1460)), congestion(1460, 5000));
}

int main(void) {
    sample_rows();
    many_samples_row();
    all_backoff_rows();
    first_window_rows();
    acked_rows();
    lost_and_idle_rows();
    printf("flow: %u rows, %u failed\n", rows, failures);
    return failures == 0 ? 0 : 1;
}
