/* The rules for one segment: RFC 9293, 3.10.7, with the challenge ACK of
   RFC 5961. Sequence numbers are modulo 2^32, so each comparison is a
   comparison of two distances. */
#include "tcp_segment.h"

/* The distance from one number up to a second number. */
static uint32_t tcp_distance(TcpSeq from, TcpSeq to)
{
    return (uint32_t)(to.bits - from.bits);
}

/* With window 0 no number is in the window. */
static int tcp_in_window(TcpReceive receive, TcpSeq seq)
{
    return tcp_distance(receive.next, seq) < receive.window.bytes;
}

/* An empty segment has no last number. */
int tcp_is_acceptable(TcpReceive receive, TcpSeq first, TcpLength length)
{
    TcpSeq last;
    if (!length.count)
        return first.bits == receive.next.bits || tcp_in_window(receive, first);
    last.bits = (uint32_t)(first.bits + length.count - 1u);
    return tcp_in_window(receive, first) || tcp_in_window(receive, last);
}

TcpPlace tcp_place(TcpReceive receive, TcpSeq seq)
{
    if (seq.bits == receive.next.bits)
        return TCP_NEXT;
    return tcp_in_window(receive, seq) ? TCP_INSIDE : TCP_OUTSIDE;
}

/* The order of the tests is important: an ACK of our FIN is also fresh, and an
   ACK of una is old. */
TcpAck tcp_ack_kind(TcpSend send, TcpSeq ack)
{
    if (send.fin == TCP_FIN_SENT && ack.bits == send.max.bits)
        return TCP_ACK_COVERS_FIN;
    if (tcp_distance(ack, send.una) <= send.offered.bytes)
        return TCP_ACK_OLD;
    if (tcp_distance(send.una, ack) <= tcp_distance(send.una, send.max))
        return TCP_ACK_FRESH;
    return tcp_distance(send.max, ack) < UINT32_C(0x80000000)
        ? TCP_ACK_FUTURE : TCP_ACK_ANCIENT;
}

static TcpAnswer tcp_answer_event(TcpEvent event)
{
    TcpAnswer answer;
    answer.kind = TCP_ANSWER_EVENT;
    answer.event = event;
    return answer;
}

/* The answer for a value outside its enum. No correct value gives it, and it
   closes the connection. */
static TcpAnswer tcp_answer_outside(void)
{
    return tcp_answer_event(EVENT_GIVE_UP);
}

/* An answer with no event. The event field has a value only for safety. */
static TcpAnswer tcp_answer_only(TcpAnswerKind kind)
{
    TcpAnswer answer = tcp_answer_outside();
    answer.kind = kind;
    return answer;
}

/* The event of a segment with no FIN, or of the same segment with a FIN. */
static TcpAnswer tcp_answer_by_fin(TcpPeerFin fin, TcpEvent without, TcpEvent with)
{
    switch (fin) {
    case TCP_PEER_FIN_NONE:
        return tcp_answer_event(without);
    case TCP_PEER_FIN_IN_ORDER:
        return tcp_answer_event(with);
    }
    return tcp_answer_outside();
}

/* SYN-SENT has no receive window, so only the ACK can make a reset valid. */
static TcpAnswer tcp_reset_by_ack(TcpAck ack)
{
    switch (ack) {
    case TCP_ACK_FRESH:
        return tcp_answer_event(EVENT_RESET);
    case TCP_ACK_ABSENT:
    case TCP_ACK_ANCIENT:
    case TCP_ACK_OLD:
    case TCP_ACK_COVERS_FIN:
    case TCP_ACK_FUTURE:
        return tcp_answer_only(TCP_ANSWER_DROP);
    }
    return tcp_answer_outside();
}

static TcpAnswer tcp_reset_by_place(TcpPlace place)
{
    switch (place) {
    case TCP_NEXT:
        return tcp_answer_event(EVENT_RESET);
    case TCP_INSIDE:
        return tcp_answer_only(TCP_ANSWER_CHALLENGE);
    case TCP_OUTSIDE:
        return tcp_answer_only(TCP_ANSWER_DROP);
    }
    return tcp_answer_outside();
}

TcpAnswer tcp_reset_answer(TcpPhase phase, TcpAck ack, TcpPlace place)
{
    switch (phase) {
    case PHASE_CLOSED:
    case PHASE_LISTEN:
        return tcp_answer_only(TCP_ANSWER_DROP);
    case PHASE_SYN_SENT:
        return tcp_reset_by_ack(ack);
    case PHASE_HEARD:
    case PHASE_CROSSED:
    case PHASE_ESTABLISHED:
    case PHASE_FIN_WAIT_1:
    case PHASE_FIN_WAIT_2:
    case PHASE_CLOSE_WAIT:
    case PHASE_CLOSING:
    case PHASE_LAST_ACK:
    case PHASE_TIME_WAIT:
        return tcp_reset_by_place(place);
    }
    return tcp_answer_outside();
}

/* A SYN with a bad ACK. In PHASE_HEARD the state table answers the SYN. In
   PHASE_CROSSED the SYN gets a challenge. */
static TcpAnswer tcp_opening_bad_syn(TcpPhase phase, TcpPeerFin fin)
{
    if (phase == PHASE_HEARD)
        return tcp_answer_event(EVENT_SYN_ACK);
    if (phase == PHASE_CROSSED)
        return tcp_answer_only(TCP_ANSWER_CHALLENGE);
    return tcp_answer_by_fin(fin, EVENT_ACK_FIN, EVENT_FIN_ACK_FIN);
}

static TcpAnswer tcp_opening_syn(TcpPhase phase, TcpAck ack, TcpPeerFin fin)
{
    switch (ack) {
    case TCP_ACK_ABSENT:
        return tcp_answer_event(EVENT_SYN);
    case TCP_ACK_FRESH:
        return tcp_answer_event(EVENT_SYN_ACK);
    case TCP_ACK_ANCIENT:
    case TCP_ACK_OLD:
    case TCP_ACK_COVERS_FIN:
    case TCP_ACK_FUTURE:
        return tcp_opening_bad_syn(phase, fin);
    }
    return tcp_answer_outside();
}

/* With no SYN and no ACK, only PHASE_CLOSED has an answer to the segment. */
static TcpAnswer tcp_opening_plain(TcpPhase phase, TcpAck ack, TcpPeerFin fin)
{
    switch (ack) {
    case TCP_ACK_ABSENT:
        return phase == PHASE_CLOSED
            ? tcp_answer_event(EVENT_ACK_SYN) : tcp_answer_only(TCP_ANSWER_DROP);
    case TCP_ACK_FRESH:
        return tcp_answer_by_fin(fin, EVENT_ACK_SYN, EVENT_FIN);
    case TCP_ACK_ANCIENT:
    case TCP_ACK_OLD:
    case TCP_ACK_COVERS_FIN:
    case TCP_ACK_FUTURE:
        return tcp_answer_by_fin(fin, EVENT_ACK_FIN, EVENT_FIN_ACK_FIN);
    }
    return tcp_answer_outside();
}

/* The five phases before the connection is open. */
static TcpAnswer tcp_opening_answer(TcpPhase phase, TcpSyn syn, TcpAck ack, TcpPeerFin fin)
{
    switch (syn) {
    case TCP_SYN_SET:
        return tcp_opening_syn(phase, ack, fin);
    case TCP_SYN_CLEAR:
        return tcp_opening_plain(phase, ack, fin);
    }
    return tcp_answer_outside();
}

static TcpAnswer tcp_open_plain(TcpAck ack, TcpPeerFin fin)
{
    switch (ack) {
    case TCP_ACK_ABSENT:
        return tcp_answer_only(TCP_ANSWER_DROP);
    case TCP_ACK_ANCIENT:
    case TCP_ACK_FUTURE:
        return tcp_answer_only(TCP_ANSWER_CHALLENGE);
    case TCP_ACK_OLD:
    case TCP_ACK_FRESH:
        return tcp_answer_by_fin(fin, EVENT_ACK_SYN, EVENT_FIN);
    case TCP_ACK_COVERS_FIN:
        return tcp_answer_by_fin(fin, EVENT_ACK_FIN, EVENT_FIN_ACK_FIN);
    }
    return tcp_answer_outside();
}

/* The seven phases of an open connection. Each SYN gets a challenge. */
static TcpAnswer tcp_open_answer(TcpSyn syn, TcpAck ack, TcpPeerFin fin)
{
    switch (syn) {
    case TCP_SYN_SET:
        return tcp_answer_only(TCP_ANSWER_CHALLENGE);
    case TCP_SYN_CLEAR:
        return tcp_open_plain(ack, fin);
    }
    return tcp_answer_outside();
}

TcpAnswer tcp_segment_answer(TcpPhase phase, TcpSyn syn, TcpAck ack, TcpPeerFin fin)
{
    switch (phase) {
    case PHASE_CLOSED:
    case PHASE_LISTEN:
    case PHASE_SYN_SENT:
    case PHASE_HEARD:
    case PHASE_CROSSED:
        return tcp_opening_answer(phase, syn, ack, fin);
    case PHASE_ESTABLISHED:
    case PHASE_FIN_WAIT_1:
    case PHASE_FIN_WAIT_2:
    case PHASE_CLOSE_WAIT:
    case PHASE_CLOSING:
    case PHASE_LAST_ACK:
    case PHASE_TIME_WAIT:
        return tcp_open_answer(syn, ack, fin);
    }
    return tcp_answer_outside();
}
