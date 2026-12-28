#ifndef CONCLAVE_TCP_STATE_H
#define CONCLAVE_TCP_STATE_H

/* SYN-RECEIVED is two phases. PHASE_HEARD comes from LISTEN and PHASE_CROSSED
   comes from SYN-SENT. RFC 9293 gives them different answers to a reset. */
typedef enum {
    PHASE_CLOSED, PHASE_LISTEN, PHASE_SYN_SENT, PHASE_HEARD, PHASE_CROSSED,
    PHASE_ESTABLISHED, PHASE_FIN_WAIT_1, PHASE_FIN_WAIT_2, PHASE_CLOSE_WAIT,
    PHASE_CLOSING, PHASE_LAST_ACK, PHASE_TIME_WAIT
} TcpPhase;

/* The first three events are calls. The next seven are accepted segments.
   Data and a window update change no phase, so they are not events. */
typedef enum {
    EVENT_ACTIVE_OPEN,
    EVENT_PASSIVE_OPEN,
    EVENT_CLOSE,
    EVENT_SYN,          /* SYN with no ACK. */
    EVENT_SYN_ACK,      /* SYN and an ACK that covers our SYN. */
    EVENT_ACK_SYN,      /* An ACK that covers our SYN and not our FIN. */
    EVENT_ACK_FIN,      /* An ACK that covers our FIN. */
    EVENT_FIN,          /* FIN and an ACK as in EVENT_ACK_SYN. */
    EVENT_FIN_ACK_FIN,  /* FIN and an ACK as in EVENT_ACK_FIN. */
    EVENT_RESET,
    EVENT_EXPIRE,       /* The TIME-WAIT timer. */
    EVENT_GIVE_UP       /* The R2 limit or the user time-out. */
} TcpEvent;

typedef enum {
    REPLY_QUIET, REPLY_SEND_SYN, REPLY_SEND_SYN_ACK, REPLY_SEND_ACK,
    REPLY_SEND_FIN, REPLY_SEND_RESET
} TcpReply;

typedef struct {
    TcpPhase next;
    TcpReply reply;
} TcpMove;

/* Give the next phase and the one reply. The caller first checks that a
   segment is acceptable. A value outside its enum gives PHASE_CLOSED. */
TcpMove tcp_step(TcpPhase phase, TcpEvent event);

#endif
