#ifndef CONCLAVE_TCP_H
#define CONCLAVE_TCP_H

#include "ether_link.h"
#include "tcp_ring.h"
#include "tcp_state.h"
#include "tcp_wire.h"

/* TCP connections. On a slot of a channel data go in one direction only: from the
   end that calls tcp_connect to the end that calls tcp_listen. On a slot of a client
   (tcp_offer) data go in both directions. tcp_poll sends queued segments.
   tcp_close and tcp_abort can send a reset before they return. */

#define TCP_SLOTS 32u                          /* The slots of channels: 0 to 31. */
#define TCP_CLIENTS 4u                         /* The slots of clients: 32 to 35. */

typedef struct { unsigned index; } TcpSlot;    /* Less than TCP_SLOTS + TCP_CLIENTS. */

typedef struct {
    LinkPeer peer;                             /* In the list of link_start. */
    Ipv4Address address;                       /* The address of that peer. */
    TcpPort own, other;
    TcpMemory memory;                          /* Send ring or receive ring. */
} TcpSetup;

typedef enum {
    TCP_END_NONE, TCP_END_PEER_CLOSED, TCP_END_RESET, TCP_END_GAVE_UP
} TcpEnd;                                      /* The first end stays. */

/* waiting: the bytes to send that the peer did not acknowledge. */
typedef struct { TcpPhase phase; TcpEnd end; size_t waiting; } TcpReport;

/* All slots are closed and empty. Call link_start first. */
void tcp_start(void);

/* An active open. The slot is closed. `memory` is the send ring. */
void tcp_connect(TcpSlot slot, TcpSetup setup, Instant now);

/* A passive open for one peer address and port. The slot is closed. `memory` is
   the receive ring. */
void tcp_listen(TcpSlot slot, TcpSetup setup);

typedef struct {
    TcpPort own;
    TcpMemory in, out;                         /* Receive ring and send ring. */
} TcpOffer;

/* A passive open for any client. The slot is TCP_SLOTS or more, and it is closed. The
   segments go to the hardware address that sent the SYN. A SYN gets no reply if each slot
   with this port has a client or is closed. A SYN with the address and the ports of a slot
   of a channel is no client: it gets a reset if that slot is closed. */
void tcp_offer(TcpSlot slot, TcpOffer offer);

/* Copies the bytes that fit, and gives their count. */
size_t tcp_write(TcpSlot slot, const uint8_t *bytes, size_t size);

/* Moves out at most `size` bytes, and gives their count. The bytes stay readable
   after the end of the connection, until the next open of the slot. */
size_t tcp_read(TcpSlot slot, uint8_t *bytes, size_t size);

/* The count of the bytes that tcp_read can give now. */
size_t tcp_ready(TcpSlot slot);

/* Closes a slot in LISTEN or SYN-SENT at once. A receiver with unread bytes
   closes at once and tries to send a reset. Otherwise the next polls send
   a FIN after any queued bytes. A slot of a client takes bytes also after this. */
void tcp_close(TcpSlot slot);

/* Closes the slot at once. A reset, if due, is tried only once. After its FIN and our
   tcp_close, a client gets the reset until the ACK of our FIN comes. */
void tcp_abort(TcpSlot slot);

TcpReport tcp_report(TcpSlot slot);

/* Reads the frames, then does the timers, then sends. */
void tcp_poll(Instant now);

/* Gives 1 and the time of the next timer, or 0 and no change if no timer runs. */
int tcp_next_timer(Instant *when);

#endif
