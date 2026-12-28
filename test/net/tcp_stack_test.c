/* Standalone C99 verification of RFC 9293 TCP state transitions,
 * RFC 5961 segment/reset/ACK classification, wraparound sequence math,
 * and ring/flow invariants in libcore_net.a. */
#include "tcp_flow.h"
#include "tcp_ring.h"
#include "tcp_segment.h"
#include "tcp_state.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;

static void need(int ok, const char *what) {
  checks++;
  if (!ok) {
    fprintf(stderr, "tcp_stack_test: failed: %s\n", what);
    exit(1);
  }
}

static void test_state_machine(void) {
  TcpMove m;
  /* Active 3-way handshake */
  m = tcp_step(PHASE_CLOSED, EVENT_ACTIVE_OPEN);
  need(m.next == PHASE_SYN_SENT && m.reply == REPLY_SEND_SYN, "active open");
  m = tcp_step(PHASE_SYN_SENT, EVENT_SYN_ACK);
  need(m.next == PHASE_ESTABLISHED && m.reply == REPLY_SEND_ACK, "syn-ack establishes");

  /* Passive 3-way handshake */
  m = tcp_step(PHASE_CLOSED, EVENT_PASSIVE_OPEN);
  need(m.next == PHASE_LISTEN && m.reply == REPLY_QUIET, "passive open");
  m = tcp_step(PHASE_LISTEN, EVENT_SYN);
  need(m.next == PHASE_HEARD && m.reply == REPLY_SEND_SYN_ACK, "listen syn");
  m = tcp_step(PHASE_HEARD, EVENT_ACK_SYN);
  need(m.next == PHASE_ESTABLISHED && m.reply == REPLY_QUIET, "heard ack establishes");

  /* Simultaneous open & RFC 9293 reset distinction (HEARD -> LISTEN vs CROSSED -> CLOSED) */
  m = tcp_step(PHASE_SYN_SENT, EVENT_SYN);
  need(m.next == PHASE_CROSSED && m.reply == REPLY_SEND_SYN_ACK, "simultaneous syn");
  m = tcp_step(PHASE_HEARD, EVENT_RESET);
  need(m.next == PHASE_LISTEN && m.reply == REPLY_QUIET, "reset in HEARD returns to LISTEN");
  m = tcp_step(PHASE_CROSSED, EVENT_RESET);
  need(m.next == PHASE_CLOSED && m.reply == REPLY_QUIET, "reset in CROSSED closes");

  /* Active close -> FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT -> CLOSED */
  m = tcp_step(PHASE_ESTABLISHED, EVENT_CLOSE);
  need(m.next == PHASE_FIN_WAIT_1 && m.reply == REPLY_SEND_FIN, "active close");
  m = tcp_step(PHASE_FIN_WAIT_1, EVENT_ACK_FIN);
  need(m.next == PHASE_FIN_WAIT_2 && m.reply == REPLY_QUIET, "fin acked");
  m = tcp_step(PHASE_FIN_WAIT_2, EVENT_FIN);
  need(m.next == PHASE_TIME_WAIT && m.reply == REPLY_SEND_ACK, "peer fin -> time wait");
  m = tcp_step(PHASE_TIME_WAIT, EVENT_EXPIRE);
  need(m.next == PHASE_CLOSED && m.reply == REPLY_QUIET, "time wait expire");

  /* Passive close -> CLOSE_WAIT -> LAST_ACK -> CLOSED */
  m = tcp_step(PHASE_ESTABLISHED, EVENT_FIN);
  need(m.next == PHASE_CLOSE_WAIT && m.reply == REPLY_SEND_ACK, "peer fin -> close wait");
  m = tcp_step(PHASE_CLOSE_WAIT, EVENT_CLOSE);
  need(m.next == PHASE_LAST_ACK && m.reply == REPLY_SEND_FIN, "close wait -> last ack");
  m = tcp_step(PHASE_LAST_ACK, EVENT_ACK_FIN);
  need(m.next == PHASE_CLOSED && m.reply == REPLY_QUIET, "last ack -> closed");

  /* Out-of-range enum returns the sentinel {PHASE_CLOSED, REPLY_SEND_ACK} */
  m = tcp_step((TcpPhase)99, EVENT_SYN);
  need(m.next == PHASE_CLOSED && m.reply == REPLY_SEND_ACK, "out-of-range phase sentinel");
}

static void test_segment_rules(void) {
  /* Wraparound across 0xFFFFFFFF */
  TcpReceive rcv = {{0xFFFFFFF0u}, {64u}};
  TcpSend snd = {{0xFFFFFFE0u}, {0x00000010u}, {1024u}, TCP_FIN_UNSENT};
  TcpAnswer ans;

  need(tcp_is_acceptable(rcv, (TcpSeq){0xFFFFFFF0u}, (TcpLength){0u}) == 1, "zero-len at RCV.NXT");
  need(tcp_is_acceptable(rcv, (TcpSeq){0x00000010u}, (TcpLength){8u}) == 1, "wrapped inside window");
  need(tcp_is_acceptable(rcv, (TcpSeq){0x00000040u}, (TcpLength){1u}) == 0, "past right edge");
  need(tcp_place(rcv, (TcpSeq){0xFFFFFFF0u}) == TCP_NEXT, "exact RCV.NXT");
  need(tcp_place(rcv, (TcpSeq){0x00000004u}) == TCP_INSIDE, "wrapped in-window seq");
  need(tcp_place(rcv, (TcpSeq){0xFFFFFF00u}) == TCP_OUTSIDE, "old seq outside window");

  need(tcp_ack_kind(snd, (TcpSeq){0xFFFFFFE0u}) == TCP_ACK_OLD, "ack == SND.UNA is old");
  need(tcp_ack_kind(snd, (TcpSeq){0x00000004u}) == TCP_ACK_FRESH, "wrapped fresh ack");
  need(tcp_ack_kind(snd, (TcpSeq){0x00000011u}) == TCP_ACK_FUTURE, "future ack");

  /* RFC 5961 reset mitigation: in-window non-exact RST produces challenge ACK, exact RST resets */
  ans = tcp_reset_answer(PHASE_ESTABLISHED, TCP_ACK_OLD, TCP_INSIDE);
  need(ans.kind == TCP_ANSWER_CHALLENGE, "RFC 5961 in-window non-exact RST -> challenge ACK");
  ans = tcp_reset_answer(PHASE_ESTABLISHED, TCP_ACK_OLD, TCP_NEXT);
  need(ans.kind == TCP_ANSWER_EVENT && ans.event == EVENT_RESET, "exact RST resets");
  ans = tcp_reset_answer(PHASE_ESTABLISHED, TCP_ACK_OLD, TCP_OUTSIDE);
  need(ans.kind == TCP_ANSWER_DROP, "out-of-window RST dropped");

  /* RFC 5961 SYN in ESTABLISHED -> challenge ACK */
  ans = tcp_segment_answer(PHASE_ESTABLISHED, TCP_SYN_SET, TCP_ACK_FRESH, TCP_PEER_FIN_NONE);
  need(ans.kind == TCP_ANSWER_CHALLENGE, "RFC 5961 SYN in ESTABLISHED -> challenge ACK");
  ans = tcp_segment_answer(PHASE_ESTABLISHED, TCP_SYN_CLEAR, TCP_ACK_FRESH, TCP_PEER_FIN_IN_ORDER);
  need(ans.kind == TCP_ANSWER_EVENT && ans.event == EVENT_FIN, "in-order FIN event");
}

static void test_ring_and_flow(void) {
  uint8_t storage[16];
  uint8_t out[16];
  TcpRing ring = tcp_ring_empty((TcpMemory){storage, sizeof(storage)});
  TcpRtt rtt = tcp_rtt_first();
  TcpCongestion cwnd = tcp_congestion_first((TcpSegmentSize){1460u});

  need(tcp_ring_put(&ring, (const uint8_t *)"hello-core", 10u) == 10u, "ring put");
  need(tcp_ring_take(&ring, out, 6u) == 6u && !memcmp(out, "hello-", 6u), "ring take prefix");
  need(tcp_ring_put(&ring, (const uint8_t *)"12345678", 8u) == 8u, "ring wrap put");
  need(tcp_ring_take(&ring, out, 12u) == 12u && !memcmp(out, "core12345678", 12u), "ring wrap take");

  rtt = tcp_rtt_sample(rtt, (TcpTime){100u * 1000000u});
  need(rtt.kind == TCP_RTT_KNOWN && rtt.limit.ns >= 1000u * 1000000u, "RFC 6298 first RTT");
  cwnd = tcp_congestion_acked(cwnd, (TcpSegmentSize){1460u}, (TcpBytes){1460u});
  need(cwnd.window.count > 1460u, "RFC 5681 slow start grows cwnd");
}

int main(void) {
  test_state_machine();
  test_segment_rules();
  test_ring_and_flow();
  printf("tcp_stack: %u RFC 9293 / RFC 5961 / ring / flow checks ok\n", checks);
  return 0;
}
