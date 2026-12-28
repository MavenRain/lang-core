#ifndef CONCLAVE_TCP_SEGMENT_H
#define CONCLAVE_TCP_SEGMENT_H

#include "tcp_state.h"
#include <stdint.h>

/* The pure rules for one segment: RFC 9293, 3.10.7, and RFC 5961. */

typedef struct { uint32_t bits; } TcpSeq;
typedef struct { uint16_t bytes; } TcpWindow;
typedef struct { uint16_t count; } TcpLength;
typedef struct { TcpSeq next; TcpWindow window; } TcpReceive;
typedef enum { TCP_FIN_UNSENT, TCP_FIN_SENT } TcpOurFin;
typedef struct { TcpSeq una, max; TcpWindow offered; TcpOurFin fin; } TcpSend;
typedef enum { TCP_OUTSIDE, TCP_INSIDE, TCP_NEXT } TcpPlace;
typedef enum { TCP_ACK_ABSENT, TCP_ACK_ANCIENT, TCP_ACK_OLD, TCP_ACK_FRESH, TCP_ACK_COVERS_FIN, TCP_ACK_FUTURE } TcpAck;
typedef enum { TCP_SYN_CLEAR, TCP_SYN_SET } TcpSyn;
typedef enum { TCP_PEER_FIN_NONE, TCP_PEER_FIN_IN_ORDER } TcpPeerFin;
typedef enum { TCP_ANSWER_EVENT, TCP_ANSWER_CHALLENGE, TCP_ANSWER_DROP } TcpAnswerKind;
typedef struct { TcpAnswerKind kind; TcpEvent event; } TcpAnswer; /* event: only for TCP_ANSWER_EVENT */
int tcp_is_acceptable(TcpReceive receive, TcpSeq first, TcpLength length);
TcpPlace tcp_place(TcpReceive receive, TcpSeq seq);
TcpAck tcp_ack_kind(TcpSend send, TcpSeq ack);
TcpAnswer tcp_reset_answer(TcpPhase phase, TcpAck ack, TcpPlace place);
TcpAnswer tcp_segment_answer(TcpPhase phase, TcpSyn syn, TcpAck ack, TcpPeerFin fin);

#endif
