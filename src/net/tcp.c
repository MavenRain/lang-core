#include "tcp.h"
#include "tcp_flow.h"

/* The order of this file: numbers, one connection, output, segment in, timers,
   calls. */

/* Numbers. */

static TcpSeq tcp_seq_plus(TcpSeq seq, uint32_t count)
{
    seq.bits += count;
    return seq;
}

static int tcp_seq_same(TcpSeq a, TcpSeq b)
{
    return a.bits == b.bits;
}

/* 1 if `a` comes after `b`. The numbers go round at 2^32: RFC 9293, 3.4. */
static int tcp_seq_after(TcpSeq a, TcpSeq b)
{
    uint32_t ahead = a.bits - b.bits;
    return ahead != 0 && ahead < 0x80000000u;
}

static size_t tcp_smaller(size_t a, size_t b)
{
    return a < b ? a : b;
}

/* The time of a timer that does not run. */
#define TCP_NEVER ((Instant){UINT64_MAX})
#define TCP_SECONDS(count) ((TcpTime){(uint64_t)(count) * 1000000000u})

/* How long the peer can give no new ACK. A SYN gets more time: RFC 9293, 3.8.3. */
#define TCP_GIVE_UP_SYN TCP_SECONDS(180)
#define TCP_GIVE_UP_DATA TCP_SECONDS(100)
/* Two times the longest life of a segment: RFC 9293, 3.4.2. */
#define TCP_TWO_LIVES TCP_SECONDS(240)
/* The longest time between two tries: RFC 6298, 2.5. A SYN has a shorter one. */
#define TCP_MOST_WAIT TCP_SECONDS(60)
#define TCP_MOST_SYN_WAIT TCP_SECONDS(8)
/* How long a small segment waits for a larger window: RFC 9293, 3.8.6.2.1. */
#define TCP_SMALL_WAIT ((TcpTime){500000000u})
/* The time to the next question for the hardware address. */
#define TCP_RESOLVE_WAIT TCP_SECONDS(1)

static Instant tcp_time_plus(Instant from, TcpTime wait)
{
    from.ns += wait.ns;
    return from;
}

/* The wait times 2, at most TCP_MOST_WAIT. */
static TcpTime tcp_longer_wait(TcpTime wait)
{
    const TcpTime most = TCP_MOST_WAIT;
    wait.ns *= 2;
    return wait.ns < most.ns ? wait : most;
}

/* One connection. */

/* tcp_connect, tcp_listen, tcp_offer. */
typedef enum { TCP_SENDER, TCP_RECEIVER, TCP_SERVER } TcpSide;
typedef enum { TCP_DUE_NONE, TCP_DUE_ACK } TcpDue;

/* Our SYN: not acknowledged, sent again after a time-out and not acknowledged, or
   acknowledged. */
typedef enum { TCP_SYN_ONCE, TCP_SYN_AGAIN, TCP_SYN_DONE } TcpSynSent;

/* The one segment that measures the round-trip time. */
typedef enum { TCP_TIMED_NONE, TCP_TIMED_ONE } TcpTimedKind;
typedef struct { TcpTimedKind kind; TcpSeq end; Instant since; } TcpTimed;

/* A small segment waits, or it can go because it waited for TCP_SMALL_WAIT. */
typedef enum { TCP_SMALL_WAITS, TCP_SMALL_GOES } TcpSmall;

/* All timers of a connection, in the order in which they act. A connection that ends
   stops the others. */
typedef enum {
    TCP_TIMER_GIVE_UP,                         /* The peer gives no new ACK. */
    TCP_TIMER_TIME_WAIT,                       /* The end of timeWait. */
    TCP_TIMER_AGAIN,                           /* The time-out of the segment at una. */
    TCP_TIMER_PROBE,                           /* The window is 0 or too small. */
    TCP_TIMER_RESOLVE                          /* No hardware address. */
} TcpTimer;

static const TcpTimer tcp_all_timers[] = {
    TCP_TIMER_GIVE_UP, TCP_TIMER_TIME_WAIT, TCP_TIMER_AGAIN, TCP_TIMER_PROBE,
    TCP_TIMER_RESOLVE
};
#define TCP_TIMERS (sizeof tcp_all_timers / sizeof tcp_all_timers[0])

typedef struct {
    TcpSetup setup;
    TcpSide side;
    TcpPhase phase;
    TcpEnd end;
    LinkAddress client;                        /* A server: the source of the SYN. */
    TcpRing in, out;                           /* One that the side does not use has size 0. */
    TcpSeq iss, una, next, max;                /* SND numbers. */
    TcpSeq wl1, wl2;
    TcpWindow window, offered;                 /* SND.WND, MAX.SND.WND */
    TcpSeq receive_next, receive_edge;
    TcpSegmentSize segment;
    TcpCongestion congestion;
    TcpLoss loss;                              /* For the segment at una. */
    TcpRtt rtt;
    TcpTimed timed;
    TcpSynSent syn;
    TcpDue due;
    Instant sent;                              /* The last segment with data. */
    TcpTime probe_wait;                        /* For a window that is 0. */
    TcpSmall small;
    Instant timers[TCP_TIMERS];                /* For each TcpTimer. TCP_NEVER: stopped. */
} TcpConnection;

#define TCP_ALL_SLOTS (TCP_SLOTS + TCP_CLIENTS)

static TcpConnection tcp_slots[TCP_ALL_SLOTS];

/* The time of the last tcp_poll or tcp_connect. */
static Instant tcp_now;

/* The window of a sender. It gets no data, but its peer can send a FIN. */
#define TCP_SENDER_WINDOW 2u
/* The MSS of a peer that sends no option: RFC 9293, 3.7.1. */
#define TCP_DEFAULT_MSS 536u
/* The most data bytes in a segment to or from a client. It can be behind a router, and
   each IPv4 path takes this size: RFC 9293, 3.7.1. */
#define TCP_CLIENT_MSS 536u

static void tcp_timer_start(TcpConnection *c, TcpTimer timer, TcpTime wait)
{
    c->timers[timer] = tcp_time_plus(tcp_now, wait);
}

static void tcp_timer_stop(TcpConnection *c, TcpTimer timer)
{
    c->timers[timer] = TCP_NEVER;
}

static int tcp_timer_runs(const TcpConnection *c, TcpTimer timer)
{
    return c->timers[timer].ns != UINT64_MAX;
}

static void tcp_stop_timers(TcpConnection *c)
{
    size_t i;
    for (i = 0; i < TCP_TIMERS; ++i) tcp_timer_stop(c, tcp_all_timers[i]);
}

/* The next probe is the first one of a new time without a sufficient window. It comes
   after one time-out: RFC 9293, 3.8.6.1. */
static void tcp_stop_probe(TcpConnection *c)
{
    tcp_timer_stop(c, TCP_TIMER_PROBE);
    c->probe_wait = c->rtt.limit;
    c->small = TCP_SMALL_WAITS;
}

/* A closed and empty slot. */
static void tcp_empty(TcpConnection *c)
{
    static const TcpConnection zero;
    *c = zero;
    tcp_stop_timers(c);
}

/* A new connection in this phase, with no ring. No field keeps its old value. */
static void tcp_begin(TcpConnection *c, TcpSetup setup, TcpSide side, TcpPhase phase)
{
    tcp_empty(c);
    c->setup = setup;
    c->side = side;
    c->phase = phase;
    c->segment.bytes = TCP_DEFAULT_MSS;
    c->congestion = tcp_congestion_first(c->segment);
    c->rtt = tcp_rtt_first();
    c->probe_wait = c->rtt.limit;
}

static void tcp_begin_listen(TcpConnection *c, TcpSetup setup)
{
    tcp_begin(c, setup, TCP_RECEIVER, tcp_step(PHASE_CLOSED, EVENT_PASSIVE_OPEN).next);
    c->in = tcp_ring_empty(setup.memory);
}

/* Our first number: RFC 9293, 3.4.1, a clock with a step of about 4 microseconds. Our
   SYN waits from now on. */
static void tcp_first_number(TcpConnection *c)
{
    tcp_timer_start(c, TCP_TIMER_GIVE_UP, TCP_GIVE_UP_SYN);
    c->iss.bits = (uint32_t)(tcp_now.ns / 4096);
    c->una = c->iss;
    c->next = c->iss;
    c->max = c->iss;
    c->syn = TCP_SYN_ONCE;
}

/* The first `end` stays. */
static void tcp_note_end(TcpConnection *c, TcpEnd end)
{
    if (c->end == TCP_END_NONE) c->end = end;
}

/* The end of a connection. The rings keep their bytes. */
static void tcp_finish(TcpConnection *c, TcpEnd end)
{
    c->phase = PHASE_CLOSED;
    c->due = TCP_DUE_NONE;
    tcp_stop_timers(c);
    tcp_note_end(c, end);
}

/* The most data bytes in one packet of this connection. Our MSS option has this value. */
static uint16_t tcp_own_mss(const TcpConnection *c)
{
    size_t device = link_mtu() - IPV4_HEADER - TCP_HEADER;
    return (uint16_t)(c->side == TCP_SERVER ? tcp_smaller(device, TCP_CLIENT_MSS) : device);
}

/* The most data bytes in a segment to a peer with this option. */
static TcpSegmentSize tcp_segment_limit(const TcpConnection *c, TcpMss mss)
{
    TcpSegmentSize limit;
    uint16_t own = tcp_own_mss(c);
    limit.bytes = mss.kind == TCP_MSS_PRESENT ? mss.bytes : TCP_DEFAULT_MSS;
    if (limit.bytes > own) limit.bytes = own;
    return limit;
}

/* The window for this count of free bytes. The field has 16 bits. */
static uint32_t tcp_window_for(size_t bytes)
{
    return (uint32_t)tcp_smaller(bytes, UINT16_MAX);
}

/* The window after the SYN of the peer. */
static uint32_t tcp_first_window(const TcpConnection *c)
{
    if (c->side == TCP_SENDER) return TCP_SENDER_WINDOW;
    return tcp_window_for(c->in.memory.size);
}

static TcpReceive tcp_receive_numbers(const TcpConnection *c)
{
    TcpReceive receive;
    receive.next = c->receive_next;
    receive.window.bytes = (uint16_t)(c->receive_edge.bits - c->receive_next.bits);
    return receive;
}

/* The bytes that the peer did not acknowledge. A receiver sends no bytes. */
static size_t tcp_queued(const TcpConnection *c)
{
    return c->out.used;
}

/* 1 if the program closed our side and the peer did not acknowledge our FIN. */
static int tcp_fin_waits(TcpPhase phase)
{
    switch (phase) {
    case PHASE_FIN_WAIT_1: case PHASE_CLOSING: case PHASE_LAST_ACK:
        return 1;
    case PHASE_CLOSED: case PHASE_LISTEN: case PHASE_SYN_SENT: case PHASE_HEARD:
    case PHASE_CROSSED: case PHASE_ESTABLISHED: case PHASE_FIN_WAIT_2:
    case PHASE_CLOSE_WAIT: case PHASE_TIME_WAIT:
        return 0;
    }
    return 0;
}

/* Once the peer has acknowledged our SYN, only a FIN can put more numbers
   in flight than there are bytes in the ring. The flight fits in a window.
   The ring can hold more than half the sequence space. */
static TcpOurFin tcp_our_fin(const TcpConnection *c)
{
    if (c->phase == PHASE_FIN_WAIT_2 || c->phase == PHASE_TIME_WAIT) return TCP_FIN_SENT;
    if (tcp_fin_waits(c->phase) && c->syn == TCP_SYN_DONE &&
        c->max.bits - c->una.bits > tcp_queued(c))
        return TCP_FIN_SENT;
    return TCP_FIN_UNSENT;
}

static TcpSend tcp_send_numbers(const TcpConnection *c)
{
    TcpSend send;
    send.una = c->una;
    send.max = c->max;
    send.offered = c->offered;
    send.fin = tcp_our_fin(c);
    return send;
}

/* SEQ of a segment with no data: RFC 9293, 3.10.7.4. A peer with window 0 accepts
   only the next number. */
static TcpSeq tcp_quiet_number(const TcpConnection *c)
{
    if (c->window.bytes == 0) return c->next;
    return c->max;
}

/* Output. */

/* One segment to send. Its data are the `size` bytes of the ring from `seq` on. */
typedef struct { TcpSeq seq; TcpFlags flags; size_t size; } TcpPiece;

/* TCP_HELD: the hardware address of the peer is not known. */
typedef enum { TCP_NOTHING, TCP_WENT, TCP_HELD } TcpTry;

static uint16_t tcp_window_to_send(const TcpConnection *c, TcpFlags flags)
{
    if (flags.bits & TCP_FLAG_RST) return 0;
    if (c->phase == PHASE_SYN_SENT) return TCP_SENDER_WINDOW;
    return tcp_receive_numbers(c).window.bytes;
}

static TcpHeader tcp_header(const TcpConnection *c, TcpPiece piece)
{
    int has_syn = piece.flags.bits & TCP_FLAG_SYN;
    TcpHeader header;
    header.source = c->setup.own;
    header.target = c->setup.other;
    header.seq = piece.seq;
    header.ack = c->receive_next;
    header.flags = piece.flags;
    header.window.bytes = tcp_window_to_send(c, piece.flags);
    header.mss.kind = has_syn ? TCP_MSS_PRESENT : TCP_MSS_ABSENT;
    header.mss.bytes = has_syn ? tcp_own_mss(c) : 0;
    return header;
}

/* The peer can have the numbers before `end` now. */
static void tcp_note_used(TcpConnection *c, TcpPiece piece, TcpSeq end)
{
    if (tcp_seq_after(end, c->max)) c->max = end;
    if (piece.size) c->sent = tcp_now;
}

/* The numbers after a segment from piece.seq to `end`. */
static void tcp_note_sent(TcpConnection *c, TcpPiece piece, TcpSeq end)
{
    if (tcp_seq_same(piece.seq, c->max) && c->timed.kind == TCP_TIMED_NONE) {
        c->timed.kind = TCP_TIMED_ONE;
        c->timed.end = end;
        c->timed.since = tcp_now;
    }
    c->next = end;
    c->small = TCP_SMALL_WAITS;
    tcp_note_used(c, piece, end);
}

/* The number after a segment. A SYN counts as one byte, and a FIN also. */
static TcpSeq tcp_piece_end(TcpPiece piece)
{
    uint32_t syn = piece.flags.bits & TCP_FLAG_SYN ? 1 : 0;
    uint32_t fin = piece.flags.bits & TCP_FLAG_FIN ? 1 : 0;
    return tcp_seq_plus(piece.seq, (uint32_t)piece.size + syn + fin);
}

/* Puts the data of a segment in the packet. Our SYN is acknowledged, so the first
   byte in the ring has the number una. */
static void tcp_load(const TcpConnection *c, TcpPiece piece, TcpMss mss)
{
    if (!piece.size) return;
    tcp_ring_copy(&c->out, piece.seq.bits - c->una.bits, tcp_wire_data(mss), piece.size);
}

/* Gives 1 and the hardware address of the other end, or 0 if it is not known. A client
   can be behind a router, so its address is not in the list of link_start. */
static int tcp_hardware(const TcpConnection *c, LinkAddress *hardware)
{
    if (c->side != TCP_SERVER) return link_resolve(c->setup.peer, tcp_now, hardware);
    *hardware = c->client;
    return 1;
}

/* Puts one segment on the link, or starts `resolve` and changes nothing else. */
static TcpTry tcp_put_on_link(TcpConnection *c, TcpPiece piece)
{
    LinkAddress hardware;
    TcpHeader header = tcp_header(c, piece);
    if (!tcp_hardware(c, &hardware)) {
        if (!tcp_timer_runs(c, TCP_TIMER_RESOLVE))
            tcp_timer_start(c, TCP_TIMER_RESOLVE, TCP_RESOLVE_WAIT);
        return TCP_HELD;
    }
    tcp_timer_stop(c, TCP_TIMER_RESOLVE);
    tcp_load(c, piece, header.mss);
    tcp_wire_send(hardware, c->setup.address, header, piece.size);
    if (piece.flags.bits & TCP_FLAG_ACK) c->due = TCP_DUE_NONE;
    return TCP_WENT;
}

/* Sends one segment. The next one comes after it. */
static TcpTry tcp_send(TcpConnection *c, TcpPiece piece)
{
    TcpSeq end = tcp_piece_end(piece);
    TcpTry result = tcp_put_on_link(c, piece);
    if (result == TCP_WENT && !tcp_seq_same(end, piece.seq)) tcp_note_sent(c, piece, end);
    return result;
}

static TcpTry tcp_send_syn(TcpConnection *c)
{
    TcpPiece piece;
    if (!tcp_seq_same(c->next, c->iss)) return TCP_NOTHING;
    piece.seq = c->next;
    piece.flags.bits = c->phase == PHASE_SYN_SENT ? TCP_FLAG_SYN : TCP_FLAG_SYN | TCP_FLAG_ACK;
    piece.size = 0;
    return tcp_send(c, piece);
}

static TcpTry tcp_send_ack(TcpConnection *c)
{
    TcpPiece piece;
    piece.seq = tcp_quiet_number(c);
    piece.flags.bits = TCP_FLAG_ACK;
    piece.size = 0;
    return tcp_send(c, piece);
}

/* The reset of a connection that the peer knows: RFC 9293, 3.10.5. */
static void tcp_send_reset(const TcpConnection *c, LinkAddress hardware)
{
    TcpPiece reset;
    reset.seq = tcp_quiet_number(c);
    reset.flags.bits = TCP_FLAG_RST;
    reset.size = 0;
    tcp_wire_send(hardware, c->setup.address, tcp_header(c, reset), 0);
}

/* The bytes that can go after the first `offset` ones: the smaller window counts. */
static size_t tcp_usable(const TcpConnection *c, size_t offset)
{
    size_t window = tcp_smaller(c->window.bytes, c->congestion.window.count);
    return window - tcp_smaller(window, offset);
}

/* RFC 5681, 4.1: after a time with no data, the congestion window is not correct. */
static void tcp_after_idle(TcpConnection *c)
{
    if (tcp_now.ns - c->sent.ns > c->rtt.limit.ns)
        c->congestion = tcp_congestion_idle(c->congestion, c->segment);
}

/* 1 if a time-out sends old bytes again. A probe also makes `max` larger than `next`,
   but it is not a time-out. */
static int tcp_is_repeat(const TcpConnection *c)
{
    return c->loss == TCP_LOSS_AGAIN && tcp_seq_after(c->max, c->next);
}

/* RFC 9293, 3.8.6.2.1: a small segment waits. `left` is the count of the bytes in
   the ring that did not go out. */
static int tcp_is_worth_sending(const TcpConnection *c, size_t size, size_t left)
{
    if (!size) return 0;
    return size == c->segment.bytes || size == left || 2 * size >= c->offered.bytes ||
           tcp_is_repeat(c) || c->small == TCP_SMALL_GOES;
}

/* PSH goes with the last bytes in the ring. Our FIN goes after them, and it uses one
   number of the window. */
static TcpFlags tcp_flags_for(const TcpConnection *c, size_t size, size_t left, size_t usable)
{
    TcpFlags flags;
    flags.bits = TCP_FLAG_ACK;
    if (size != left) return flags;
    if (size) flags.bits |= TCP_FLAG_PSH;
    if (tcp_fin_waits(c->phase) && size < usable) flags.bits |= TCP_FLAG_FIN;
    return flags;
}

/* The next bytes, our FIN, or the two together. */
static TcpTry tcp_send_rest(TcpConnection *c)
{
    size_t offset = c->next.bits - c->una.bits, queued = tcp_queued(c), left, usable;
    TcpPiece piece;
    if (offset > queued) return TCP_NOTHING;
    left = queued - offset;
    if (!offset && left) tcp_after_idle(c);
    usable = tcp_usable(c, offset);
    piece.seq = c->next;
    piece.size = tcp_smaller(tcp_smaller(left, usable), c->segment.bytes);
    if (!tcp_is_worth_sending(c, piece.size, left)) piece.size = 0;
    piece.flags = tcp_flags_for(c, piece.size, left, usable);
    if (!piece.size && !(piece.flags.bits & TCP_FLAG_FIN)) return TCP_NOTHING;
    return tcp_send(c, piece);
}

/* The next segment with a SYN, bytes or a FIN. */
static TcpTry tcp_send_next(TcpConnection *c)
{
    if (c->syn != TCP_SYN_DONE) return tcp_send_syn(c);
    return tcp_send_rest(c);
}

/* The first byte, or our FIN if no byte is left, for a peer with window 0. The numbers
   `next` and `timed` do not change: the next probe has the same number. */
static TcpTry tcp_send_probe(TcpConnection *c)
{
    size_t queued = tcp_queued(c);
    TcpPiece piece;
    TcpTry result;
    piece.seq = c->una;
    piece.size = tcp_smaller(queued, 1);
    piece.flags = tcp_flags_for(c, piece.size, queued, 1);
    result = tcp_put_on_link(c, piece);
    if (result == TCP_WENT) tcp_note_used(c, piece, tcp_piece_end(piece));
    return result;
}

/* A timer that runs keeps its time. */
static void tcp_timer_keep(TcpConnection *c, TcpTimer timer, int is_necessary, TcpTime wait)
{
    if (!is_necessary) tcp_timer_stop(c, timer);
    else if (!tcp_timer_runs(c, timer)) tcp_timer_start(c, timer, wait);
}

/* The timers that the numbers and the bytes make necessary, after the output. */
static void tcp_keep_timers(TcpConnection *c)
{
    const TcpTime small_wait = TCP_SMALL_WAIT;
    int is_open = c->syn == TCP_SYN_DONE;
    int has_more = tcp_queued(c) > 0 || tcp_fin_waits(c->phase);
    int is_in_flight = tcp_seq_after(c->next, c->una);
    int is_blocked = is_open && has_more && !is_in_flight &&
                     !tcp_timer_runs(c, TCP_TIMER_RESOLVE);
    tcp_timer_keep(c, TCP_TIMER_AGAIN, is_in_flight, c->rtt.limit);
    tcp_timer_keep(c, TCP_TIMER_GIVE_UP, !is_open || has_more, TCP_GIVE_UP_DATA);
    tcp_timer_keep(c, TCP_TIMER_PROBE, is_blocked, c->window.bytes ? small_wait : c->probe_wait);
}

static void tcp_output(TcpConnection *c)
{
    TcpTry last = TCP_WENT;
    if (c->phase == PHASE_CLOSED || c->phase == PHASE_LISTEN) return;
    while (last == TCP_WENT) last = tcp_send_next(c);
    if (last == TCP_NOTHING && c->due == TCP_DUE_ACK) tcp_send_ack(c);
    tcp_keep_timers(c);
}

/* Segment in. */

/* One segment for a connection. */
typedef struct {
    LinkAddress hardware;
    const TcpSegment *segment;
    TcpAck ack;
} TcpArrival;

/* SEG.LEN of RFC 9293: SYN and FIN each count as one byte. */
static uint32_t tcp_sequence_length(const TcpSegment *segment)
{
    unsigned flags = segment->header.flags.bits;
    return (uint32_t)segment->size + (flags & TCP_FLAG_SYN ? 1 : 0) +
           (flags & TCP_FLAG_FIN ? 1 : 0);
}

/* The reset for a segment that has no connection: RFC 9293, 3.10.7.1. With an ACK
   it is also the reset for a bad ACK: 3.10.7.2 to 3.10.7.4. */
static TcpHeader tcp_refusal(const TcpSegment *segment)
{
    const TcpHeader *in = &segment->header;
    int has_ack = in->flags.bits & TCP_FLAG_ACK;
    TcpHeader reset;
    reset.source = in->target;
    reset.target = in->source;
    reset.seq.bits = has_ack ? in->ack.bits : 0;
    reset.ack.bits = has_ack ? 0 : in->seq.bits + tcp_sequence_length(segment);
    reset.flags.bits = has_ack ? TCP_FLAG_RST : TCP_FLAG_RST | TCP_FLAG_ACK;
    reset.window.bytes = 0;
    reset.mss.kind = TCP_MSS_ABSENT;
    reset.mss.bytes = 0;
    return reset;
}

/* A reset gets no reply, so two hosts cannot send resets to each other without
   end. */
static void tcp_refuse(LinkAddress hardware, Ipv4Address source, const TcpSegment *segment)
{
    if (segment->header.flags.bits & TCP_FLAG_RST) return;
    tcp_wire_send(hardware, source, tcp_refusal(segment), 0);
}

/* 1 if this slot waits for a client. Its setup has no address and no other port. */
static int tcp_is_offered(const TcpConnection *c)
{
    return c->side == TCP_SERVER && c->phase == PHASE_LISTEN;
}

/* 1 if the segment has the address and the ports of this slot, open or closed. */
static int tcp_has_pair(const TcpConnection *c, Ipv4Address source, const TcpHeader *in)
{
    return c->setup.address.bits == source.bits &&
           c->setup.other.number == in->source.number &&
           c->setup.own.number == in->target.number;
}

static int tcp_is_for(const TcpConnection *c, Ipv4Address source, const TcpHeader *in)
{
    return c->phase != PHASE_CLOSED && !tcp_is_offered(c) && tcp_has_pair(c, source, in);
}

/* 1 if this is a slot of clients on the port of the segment. A closed slot keeps its
   port. */
static int tcp_serves(const TcpConnection *c, const TcpHeader *in)
{
    return c->side == TCP_SERVER && c->setup.own.number == in->target.number;
}

/* 1 if the segment asks for a new connection. */
static int tcp_is_first(const TcpHeader *in)
{
    unsigned kind = in->flags.bits & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_RST);
    return kind == TCP_FLAG_SYN;
}

/* TCP_MATCH_NONE: a reset goes out. TCP_MATCH_BUSY: no slot of the port listens. Then no
   reply goes out, and the client sends its SYN again. */
typedef enum { TCP_MATCH_NONE, TCP_MATCH_BUSY, TCP_MATCH_SLOT } TcpMatchKind;
typedef struct { TcpMatchKind kind; TcpConnection *slot; } TcpMatch;  /* slot: only in SLOT. */

static TcpMatch tcp_match(TcpMatchKind kind, TcpConnection *slot)
{
    TcpMatch match;
    match.kind = kind;
    match.slot = slot;
    return match;
}

/* The slot has this client from now on. */
static TcpMatch tcp_take_client(TcpConnection *c, LinkAddress hardware, Ipv4Address source,
                                const TcpHeader *in)
{
    c->client = hardware;
    c->setup.address = source;
    c->setup.other = in->source;
    return tcp_match(TCP_MATCH_SLOT, c);
}

/* For a segment that asks for a new connection. The pair of a channel is no client, also
   when the channel is closed. */
static TcpMatch tcp_find_client(LinkAddress hardware, Ipv4Address source, const TcpHeader *in)
{
    TcpMatchKind kind = TCP_MATCH_NONE;
    unsigned i;
    for (i = 0; i < TCP_SLOTS; ++i)
        if (tcp_has_pair(tcp_slots + i, source, in)) return tcp_match(TCP_MATCH_NONE, 0);
    for (i = TCP_SLOTS; i < TCP_ALL_SLOTS; ++i) {
        if (!tcp_serves(tcp_slots + i, in)) continue;
        if (tcp_is_offered(tcp_slots + i))
            return tcp_take_client(tcp_slots + i, hardware, source, in);
        kind = TCP_MATCH_BUSY;
    }
    return tcp_match(kind, 0);
}

/* A connection of a slot comes before a new one. */
static TcpMatch tcp_find(LinkAddress hardware, Ipv4Address source, const TcpHeader *in)
{
    unsigned i;
    for (i = 0; i < TCP_ALL_SLOTS; ++i)
        if (tcp_is_for(tcp_slots + i, source, in))
            return tcp_match(TCP_MATCH_SLOT, tcp_slots + i);
    if (tcp_is_first(in)) return tcp_find_client(hardware, source, in);
    return tcp_match(TCP_MATCH_NONE, 0);
}

/* Before the SYN of the peer there is no window. */
static int tcp_has_window(TcpPhase phase)
{
    switch (phase) {
    case PHASE_CLOSED: case PHASE_LISTEN: case PHASE_SYN_SENT:
        return 0;
    case PHASE_HEARD: case PHASE_CROSSED: case PHASE_ESTABLISHED:
    case PHASE_FIN_WAIT_1: case PHASE_FIN_WAIT_2: case PHASE_CLOSE_WAIT:
    case PHASE_CLOSING: case PHASE_LAST_ACK: case PHASE_TIME_WAIT:
        return 1;
    }
    return 0;
}

static int tcp_is_in_window(const TcpConnection *c, const TcpSegment *segment)
{
    TcpLength length;
    length.count = (uint16_t)tcp_sequence_length(segment);
    return tcp_is_acceptable(tcp_receive_numbers(c), segment->header.seq, length);
}

/* The two ends opened at the same time. This SYN,ACK has the number of the SYN
   that came before, but its ACK is new. */
static int tcp_is_crossed_answer(const TcpConnection *c, const TcpArrival *in)
{
    const TcpHeader *header = &in->segment->header;
    return c->phase == PHASE_CROSSED && header->flags.bits & TCP_FLAG_SYN &&
           in->ack == TCP_ACK_FRESH &&
           tcp_seq_same(tcp_seq_plus(header->seq, 1), c->receive_next);
}

/* The phases in which the peer can send bytes. */
static int tcp_peer_can_send(TcpPhase phase)
{
    switch (phase) {
    case PHASE_HEARD: case PHASE_CROSSED: case PHASE_ESTABLISHED:
    case PHASE_FIN_WAIT_1: case PHASE_FIN_WAIT_2:
        return 1;
    case PHASE_CLOSED: case PHASE_LISTEN: case PHASE_SYN_SENT:
    case PHASE_CLOSE_WAIT: case PHASE_CLOSING: case PHASE_LAST_ACK:
    case PHASE_TIME_WAIT:
        return 0;
    }
    return 0;
}

/* A FIN in the window is in order if the segment does not start after a gap: then all
   bytes before it are in the window too. */
static TcpPeerFin tcp_peer_fin(const TcpConnection *c, const TcpSegment *segment)
{
    const TcpHeader *header = &segment->header;
    TcpReceive receive = tcp_receive_numbers(c);
    uint32_t ahead = header->seq.bits + (uint32_t)segment->size - receive.next.bits;
    if (!(header->flags.bits & TCP_FLAG_FIN) || header->flags.bits & TCP_FLAG_SYN)
        return TCP_PEER_FIN_NONE;
    if (!tcp_peer_can_send(c->phase) || tcp_seq_after(header->seq, receive.next))
        return TCP_PEER_FIN_NONE;
    return ahead < receive.window.bytes ? TCP_PEER_FIN_IN_ORDER : TCP_PEER_FIN_NONE;
}

static TcpAnswer tcp_judge(const TcpConnection *c, const TcpArrival *in)
{
    static const TcpAnswer outside = {TCP_ANSWER_CHALLENGE, EVENT_RESET};
    const TcpHeader *header = &in->segment->header;
    int has_window = tcp_has_window(c->phase);
    TcpPlace place = TCP_OUTSIDE;
    if (has_window) place = tcp_place(tcp_receive_numbers(c), header->seq);
    if (header->flags.bits & TCP_FLAG_RST) return tcp_reset_answer(c->phase, in->ack, place);
    if (has_window && !tcp_is_in_window(c, in->segment) && !tcp_is_crossed_answer(c, in))
        return outside;
    return tcp_segment_answer(c->phase, header->flags.bits & TCP_FLAG_SYN ? TCP_SYN_SET : TCP_SYN_CLEAR,
                              in->ack, tcp_peer_fin(c, in->segment));
}

/* The SYN of the peer, in listen or synSent. */
static void tcp_take_syn(TcpConnection *c, const TcpHeader *in)
{
    if (c->phase == PHASE_LISTEN) tcp_first_number(c);
    c->receive_next = tcp_seq_plus(in->seq, 1);
    c->receive_edge = tcp_seq_plus(c->receive_next, tcp_first_window(c));
    c->segment = tcp_segment_limit(c, in->mss);
    c->window = in->window;
    c->offered = in->window;
    c->wl1 = in->seq;
    c->wl2 = c->iss;
    if (in->flags.bits & TCP_FLAG_ACK) c->wl2 = in->ack;
}

/* Our SYN is acknowledged. RFC 6298, 5.7, and RFC 5681, 3.1: a lost SYN gives a
   longer time-out and a smaller window. */
static void tcp_syn_arrived(TcpConnection *c)
{
    c->congestion = tcp_congestion_first(c->segment);
    if (c->syn == TCP_SYN_AGAIN) {
        c->congestion = tcp_congestion_after_lost_syn(c->segment);
        c->rtt = tcp_rtt_after_lost_syn();
    }
    c->syn = TCP_SYN_DONE;
}

/* The data bytes that a new ACK covers. Our SYN counts as one byte, and our FIN also. */
static TcpBytes tcp_acked_bytes(const TcpConnection *c, const TcpArrival *in)
{
    uint32_t syn = c->syn == TCP_SYN_DONE ? 0 : 1;
    uint32_t fin = in->ack == TCP_ACK_COVERS_FIN ? 1 : 0;
    TcpBytes acked;
    acked.count = in->segment->header.ack.bits - c->una.bits - syn - fin;
    return acked;
}

static void tcp_take_new_ack(TcpConnection *c, const TcpArrival *in)
{
    TcpTime sample;
    TcpSeq ack = in->segment->header.ack;
    TcpBytes acked = tcp_acked_bytes(c, in);
    if (c->side != TCP_RECEIVER) tcp_ring_drop(&c->out, acked.count);
    c->una = ack;
    if (tcp_seq_after(ack, c->next)) c->next = ack;
    c->loss = TCP_LOSS_FIRST;
    if (c->timed.kind == TCP_TIMED_ONE && !tcp_seq_after(c->timed.end, ack)) {
        sample.ns = tcp_now.ns - c->timed.since.ns;
        c->rtt = tcp_rtt_sample(c->rtt, sample);
        c->timed.kind = TCP_TIMED_NONE;
    }
    if (c->syn != TCP_SYN_DONE) tcp_syn_arrived(c);
    else if (acked.count) c->congestion = tcp_congestion_acked(c->congestion, c->segment, acked);
    tcp_timer_stop(c, TCP_TIMER_AGAIN);
    tcp_stop_probe(c);
    tcp_timer_start(c, TCP_TIMER_GIVE_UP, TCP_GIVE_UP_DATA);
}

/* The probes start again when the window becomes 0 or opens. A peer that answers with
   window 0 is there, so the time to the give-up starts again: RFC 9293, 3.8.6.1. */
static void tcp_turn_window(TcpConnection *c, TcpWindow window)
{
    if (!c->window.bytes != !window.bytes) tcp_stop_probe(c);
    if (!window.bytes) tcp_timer_start(c, TCP_TIMER_GIVE_UP, TCP_GIVE_UP_DATA);
}

/* RFC 9293, 3.10.7.4: an old segment does not change the window. */
static void tcp_take_window(TcpConnection *c, const TcpHeader *in)
{
    int is_new = tcp_seq_after(in->seq, c->wl1) ||
                 (tcp_seq_same(in->seq, c->wl1) && !tcp_seq_after(c->wl2, in->ack));
    if (!is_new) return;
    tcp_turn_window(c, in->window);
    c->window = in->window;
    c->wl1 = in->seq;
    c->wl2 = in->ack;
    if (in->window.bytes > c->offered.bytes) c->offered = in->window;
}

static void tcp_take_ack(TcpConnection *c, const TcpArrival *in)
{
    const TcpHeader *header = &in->segment->header;
    int is_good = in->ack == TCP_ACK_FRESH || in->ack == TCP_ACK_COVERS_FIN;
    if (in->ack == TCP_ACK_ABSENT) return;
    if (is_good && !tcp_seq_same(header->ack, c->una)) tcp_take_new_ack(c, in);
    if (is_good || tcp_seq_same(header->ack, c->una)) tcp_take_window(c, header);
}

/* 1 if this end takes bytes: a receiver before its close, and a server also after it.
   RFC 9112, 9.6: a reset for the bytes after our FIN can remove the response. */
static int tcp_takes_bytes(const TcpConnection *c)
{
    int is_open = c->phase == PHASE_HEARD || c->phase == PHASE_ESTABLISHED;
    int is_half = c->phase == PHASE_FIN_WAIT_1 || c->phase == PHASE_FIN_WAIT_2;
    switch (c->side) {
    case TCP_SENDER: return 0;
    case TCP_RECEIVER: return is_open;
    case TCP_SERVER: return is_open || is_half;
    }
    return 0;
}

/* RFC 9293, 3.8.6.2.2: a small step of the edge waits. The bytes in the window have
   room in the ring, so the target is never before the edge. */
static void tcp_move_edge(TcpConnection *c)
{
    size_t least = tcp_smaller(c->in.memory.size / 2, c->segment.bytes);
    TcpSeq target = tcp_seq_plus(c->receive_next, tcp_window_for(tcp_ring_free(&c->in)));
    uint32_t step = target.bits - c->receive_edge.bits;
    if (!tcp_takes_bytes(c) || !step || step < least) return;
    c->receive_edge = target;
    c->due = TCP_DUE_ACK;
}

/* The bytes of a segment from receive_next on, at most the window. */
typedef struct { const uint8_t *data; size_t size; } TcpPart;

static TcpPart tcp_part_in_order(const TcpConnection *c, const TcpSegment *segment)
{
    size_t old = tcp_smaller(c->receive_next.bits - segment->header.seq.bits, segment->size);
    TcpPart part;
    part.data = segment->data + old;
    part.size = tcp_smaller(segment->size - old, tcp_receive_numbers(c).window.bytes);
    return part;
}

/* New bytes. A reset tells the peer that no program gets them: RFC 1122, 4.2.2.13. */
static void tcp_take_part(TcpConnection *c, const TcpArrival *in, TcpPart part)
{
    if (!part.size) return;
    if (!tcp_takes_bytes(c)) {
        tcp_send_reset(c, in->hardware);
        tcp_finish(c, TCP_END_RESET);
        return;
    }
    tcp_ring_put(&c->in, part.data, part.size);
    c->receive_next = tcp_seq_plus(c->receive_next, (uint32_t)part.size);
    c->due = TCP_DUE_ACK;
    tcp_move_edge(c);
}

/* The bytes and the FIN after a gap are lost, and the peer sends them again. */
static void tcp_take_data(TcpConnection *c, const TcpArrival *in)
{
    const TcpHeader *header = &in->segment->header;
    if (header->flags.bits & TCP_FLAG_SYN || !tcp_peer_can_send(c->phase)) return;
    if (!tcp_seq_after(header->seq, c->receive_next))
        tcp_take_part(c, in, tcp_part_in_order(c, in->segment));
    else if (tcp_sequence_length(in->segment)) c->due = TCP_DUE_ACK;
}

/* The FIN of the peer uses one number. */
static void tcp_take_fin(TcpConnection *c)
{
    c->receive_next = tcp_seq_plus(c->receive_next, 1);
    c->due = TCP_DUE_ACK;
    tcp_note_end(c, TCP_END_PEER_CLOSED);
}

/* Our FIN has its ACK, so only this timer is necessary. */
static void tcp_begin_time_wait(TcpConnection *c)
{
    tcp_stop_timers(c);
    tcp_timer_start(c, TCP_TIMER_TIME_WAIT, TCP_TWO_LIVES);
}

static void tcp_enter(TcpConnection *c, TcpMove move)
{
    if (move.next == PHASE_CLOSED) {
        tcp_finish(c, TCP_END_NONE);
        return;
    }
    if (move.next == PHASE_TIME_WAIT && c->phase != PHASE_TIME_WAIT) tcp_begin_time_wait(c);
    c->phase = move.next;
    switch (move.reply) {
    case REPLY_SEND_ACK:
        c->due = TCP_DUE_ACK;
        break;
    case REPLY_SEND_SYN_ACK:
        c->next = c->iss;
        c->timed.kind = TCP_TIMED_NONE;
        break;
    case REPLY_QUIET: case REPLY_SEND_SYN: case REPLY_SEND_FIN: case REPLY_SEND_RESET:
        break;
    }
}

static void tcp_apply(TcpConnection *c, const TcpArrival *in, TcpEvent event)
{
    const TcpHeader *header = &in->segment->header;
    TcpMove move = tcp_step(c->phase, event);
    int is_opening = c->phase == PHASE_LISTEN || c->phase == PHASE_SYN_SENT;
    if (move.reply == REPLY_SEND_RESET) {
        tcp_refuse(in->hardware, c->setup.address, in->segment);
        return;
    }
    /* A server waits for its program here: only tcp_offer opens the slot again. */
    if (c->phase == PHASE_HEARD && move.next == PHASE_LISTEN) {
        if (c->side == TCP_SERVER) tcp_finish(c, TCP_END_RESET);
        else tcp_begin_listen(c, c->setup);
        return;
    }
    if (event == EVENT_RESET) {
        tcp_finish(c, TCP_END_RESET);
        return;
    }
    /* RFC 9293, 3.10.7.3, the last step: with no SYN the segment has no effect. */
    if (is_opening && !(header->flags.bits & TCP_FLAG_SYN)) return;
    if (is_opening) tcp_take_syn(c, header);
    tcp_take_ack(c, in);
    tcp_take_data(c, in);
    if (c->phase == PHASE_CLOSED) return;
    if (event == EVENT_FIN || event == EVENT_FIN_ACK_FIN) tcp_take_fin(c);
    tcp_enter(c, move);
}

/* An ACK is due. In timeWait the FIN of the peer can come again: our last ACK is lost,
   and the time starts again (RFC 9293, 3.10.7.4). */
static void tcp_challenge(TcpConnection *c, const TcpSegment *segment)
{
    TcpSeq end = tcp_seq_plus(segment->header.seq, tcp_sequence_length(segment));
    c->due = TCP_DUE_ACK;
    if (c->phase == PHASE_TIME_WAIT && segment->header.flags.bits & TCP_FLAG_FIN &&
        tcp_seq_same(end, c->receive_next))
        tcp_timer_start(c, TCP_TIMER_TIME_WAIT, TCP_TWO_LIVES);
}

/* A segment to this slot. */
static void tcp_arrive(TcpConnection *c, LinkAddress hardware, const TcpSegment *segment)
{
    TcpArrival in;
    TcpAnswer answer;
    in.hardware = hardware;
    in.segment = segment;
    in.ack = TCP_ACK_ABSENT;
    if (segment->header.flags.bits & TCP_FLAG_ACK)
        in.ack = tcp_ack_kind(tcp_send_numbers(c), segment->header.ack);
    answer = tcp_judge(c, &in);
    switch (answer.kind) {
    case TCP_ANSWER_DROP:
        break;
    case TCP_ANSWER_CHALLENGE:
        tcp_challenge(c, segment);
        break;
    case TCP_ANSWER_EVENT:
        tcp_apply(c, &in, answer.event);
        break;
    }
}

void tcp_receive(LinkAddress hardware, Ipv4Address source, const uint8_t *data, size_t size)
{
    TcpSegment segment;
    TcpMatch match;
    if (tcp_wire_read(source, data, size, &segment) != TCP_WIRE_GOOD) return;
    match = tcp_find(hardware, source, &segment.header);
    switch (match.kind) {
    case TCP_MATCH_NONE:
        tcp_refuse(hardware, source, &segment);
        break;
    case TCP_MATCH_BUSY:
        break;
    case TCP_MATCH_SLOT:
        tcp_arrive(match.slot, hardware, &segment);
        break;
    }
}

/* Timers. */

static int tcp_is_over(Instant timer)
{
    return timer.ns <= tcp_now.ns;
}

/* RFC 6298, 5.4 to 5.6, and RFC 5681, 3.1: the segment at una goes again, and the next
   time-out is longer. No segment is measured, because an ACK can be for the first one. */
static void tcp_time_out(TcpConnection *c)
{
    TcpBytes flight;
    flight.count = c->max.bits - c->una.bits;
    if (c->syn == TCP_SYN_DONE) {
        c->congestion = tcp_congestion_lost(c->congestion, c->segment, flight, c->loss);
        c->loss = TCP_LOSS_AGAIN;
        c->rtt = tcp_rtt_backoff(c->rtt, TCP_MOST_WAIT);
    } else {
        c->syn = TCP_SYN_AGAIN;
        c->rtt = tcp_rtt_backoff(c->rtt, TCP_MOST_SYN_WAIT);
    }
    c->next = c->una;
    c->timed.kind = TCP_TIMED_NONE;
}

/* With window 0 a probe goes now. Else the output sends the bytes that fit. */
static void tcp_ask_window(TcpConnection *c)
{
    if (c->window.bytes) {
        c->small = TCP_SMALL_GOES;
        return;
    }
    if (tcp_send_probe(c) != TCP_WENT) return;
    c->probe_wait = tcp_longer_wait(c->probe_wait);
    tcp_timer_start(c, TCP_TIMER_PROBE, c->probe_wait);
}

/* The output comes after this and tries again. */
static void tcp_do_timer(TcpConnection *c, TcpTimer timer)
{
    tcp_timer_stop(c, timer);
    switch (timer) {
    case TCP_TIMER_GIVE_UP:
        tcp_note_end(c, TCP_END_GAVE_UP);
        tcp_enter(c, tcp_step(c->phase, EVENT_GIVE_UP));
        break;
    case TCP_TIMER_TIME_WAIT:
        tcp_enter(c, tcp_step(c->phase, EVENT_EXPIRE));
        break;
    case TCP_TIMER_AGAIN:
        tcp_time_out(c);
        break;
    case TCP_TIMER_PROBE:
        tcp_ask_window(c);
        break;
    case TCP_TIMER_RESOLVE:
        break;
    }
}

/* The timers at or before now. */
static void tcp_do_timers(TcpConnection *c)
{
    size_t i;
    if (c->phase == PHASE_CLOSED) return;
    for (i = 0; i < TCP_TIMERS; ++i)
        if (tcp_is_over(c->timers[tcp_all_timers[i]])) tcp_do_timer(c, tcp_all_timers[i]);
}

/* The next timer of one connection. */
static Instant tcp_first_timer(const TcpConnection *c)
{
    Instant first = TCP_NEVER, one;
    size_t i;
    if (c->phase == PHASE_CLOSED) return first;
    for (i = 0; i < TCP_TIMERS; ++i) {
        one = c->timers[tcp_all_timers[i]];
        if (one.ns < first.ns) first = one;
    }
    return first;
}

/* Calls. */

void tcp_start(void)
{
    unsigned i;
    for (i = 0; i < TCP_ALL_SLOTS; ++i) tcp_empty(tcp_slots + i);
}

void tcp_connect(TcpSlot slot, TcpSetup setup, Instant now)
{
    TcpConnection *c = tcp_slots + slot.index;
    tcp_now = now;
    tcp_begin(c, setup, TCP_SENDER, tcp_step(PHASE_CLOSED, EVENT_ACTIVE_OPEN).next);
    c->out = tcp_ring_empty(setup.memory);
    tcp_first_number(c);
}

void tcp_listen(TcpSlot slot, TcpSetup setup)
{
    tcp_begin_listen(tcp_slots + slot.index, setup);
}

/* tcp_find stores the address and the port of the client. */
void tcp_offer(TcpSlot slot, TcpOffer offer)
{
    static const TcpSetup any;
    TcpConnection *c = tcp_slots + slot.index;
    tcp_begin(c, any, TCP_SERVER, tcp_step(PHASE_CLOSED, EVENT_PASSIVE_OPEN).next);
    c->setup.own = offer.own;
    c->in = tcp_ring_empty(offer.in);
    c->out = tcp_ring_empty(offer.out);
}

/* 1 if our side is not closed and is not in listen: RFC 9293, 3.10.2. */
static int tcp_can_write(TcpPhase phase)
{
    switch (phase) {
    case PHASE_SYN_SENT: case PHASE_CROSSED: case PHASE_ESTABLISHED:
    case PHASE_CLOSE_WAIT:
        return 1;
    case PHASE_CLOSED: case PHASE_LISTEN: case PHASE_HEARD:
    case PHASE_FIN_WAIT_1: case PHASE_FIN_WAIT_2: case PHASE_CLOSING:
    case PHASE_LAST_ACK: case PHASE_TIME_WAIT:
        return 0;
    }
    return 0;
}

size_t tcp_write(TcpSlot slot, const uint8_t *bytes, size_t size)
{
    TcpConnection *c = tcp_slots + slot.index;
    if (!tcp_can_write(c->phase)) return 0;
    return tcp_ring_put(&c->out, bytes, size);
}

size_t tcp_read(TcpSlot slot, uint8_t *bytes, size_t size)
{
    TcpConnection *c = tcp_slots + slot.index;
    size_t count = tcp_ring_take(&c->in, bytes, size);
    tcp_move_edge(c);
    return count;
}

size_t tcp_ready(TcpSlot slot)
{
    return tcp_slots[slot.index].in.used;
}

/* 1 if the peer can have a connection that a reset must end: RFC 9293, 3.10.5. A client
   gets the reset also in closing and lastAck: it sent no ACK for our FIN, and the last
   bytes do not go out again. */
static int tcp_abort_sends(const TcpConnection *c)
{
    switch (c->phase) {
    case PHASE_HEARD: case PHASE_CROSSED: case PHASE_ESTABLISHED:
    case PHASE_FIN_WAIT_1: case PHASE_FIN_WAIT_2: case PHASE_CLOSE_WAIT:
        return 1;
    case PHASE_CLOSING: case PHASE_LAST_ACK:
        return c->side == TCP_SERVER;
    case PHASE_CLOSED: case PHASE_LISTEN: case PHASE_SYN_SENT: case PHASE_TIME_WAIT:
        return 0;
    }
    return 0;
}

/* A reset at once if the peer can have the connection. Then the slot is closed. */
static void tcp_break(TcpConnection *c, TcpEnd end)
{
    LinkAddress hardware;
    if (tcp_abort_sends(c) && tcp_hardware(c, &hardware))
        tcp_send_reset(c, hardware);
    tcp_finish(c, end);
}

/* RFC 1122, 4.2.2.13: unread bytes are lost, and a reset tells the peer. The program of
   a server still reads them. */
void tcp_close(TcpSlot slot)
{
    TcpConnection *c = tcp_slots + slot.index;
    if (c->phase == PHASE_CLOSED) return;
    if (c->side == TCP_RECEIVER && c->in.used) tcp_break(c, TCP_END_RESET);
    else tcp_enter(c, tcp_step(c->phase, EVENT_CLOSE));
}

void tcp_abort(TcpSlot slot)
{
    tcp_break(tcp_slots + slot.index, TCP_END_NONE);
}

TcpReport tcp_report(TcpSlot slot)
{
    const TcpConnection *c = tcp_slots + slot.index;
    TcpReport report;
    report.phase = c->phase;
    report.end = c->end;
    report.waiting = tcp_queued(c);
    return report;
}

void tcp_poll(Instant now)
{
    unsigned i;
    tcp_now = now;
    link_poll(now);
    for (i = 0; i < TCP_ALL_SLOTS; ++i) tcp_do_timers(tcp_slots + i);
    for (i = 0; i < TCP_ALL_SLOTS; ++i) tcp_output(tcp_slots + i);
}

int tcp_next_timer(Instant *when)
{
    Instant first = TCP_NEVER, one;
    unsigned i;
    for (i = 0; i < TCP_ALL_SLOTS; ++i) {
        one = tcp_first_timer(tcp_slots + i);
        if (one.ns < first.ns) first = one;
    }
    if (first.ns == UINT64_MAX) return 0;
    *when = first;
    return 1;
}
