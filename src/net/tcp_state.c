/* The TCP state table of a channel. Each phase has one function and each
   event has one line in it. test/s11/ok-tcp.conc has the same table, and
   the s11-state gate compares the 144 cells. */
#include "tcp_state.h"

/* The answer for a value outside its enum. No cell has this move, so the
   gate finds a missing case. */
static const TcpMove tcp_outside = {PHASE_CLOSED, REPLY_SEND_ACK};

static TcpMove tcp_move(TcpPhase next, TcpReply reply)
{
    TcpMove move;
    move.next = next;
    move.reply = reply;
    return move;
}

static TcpMove tcp_closed(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_SYN_SENT, REPLY_SEND_SYN);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_LISTEN, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_CLOSED, REPLY_SEND_RESET);
    case EVENT_SYN_ACK: return tcp_move(PHASE_CLOSED, REPLY_SEND_RESET);
    case EVENT_ACK_SYN: return tcp_move(PHASE_CLOSED, REPLY_SEND_RESET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_CLOSED, REPLY_SEND_RESET);
    case EVENT_FIN: return tcp_move(PHASE_CLOSED, REPLY_SEND_RESET);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_CLOSED, REPLY_SEND_RESET);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_listening(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_SYN_SENT, REPLY_SEND_SYN);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_LISTEN, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_HEARD, REPLY_SEND_SYN_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_LISTEN, REPLY_SEND_RESET);
    case EVENT_ACK_SYN: return tcp_move(PHASE_LISTEN, REPLY_SEND_RESET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_LISTEN, REPLY_SEND_RESET);
    case EVENT_FIN: return tcp_move(PHASE_LISTEN, REPLY_SEND_RESET);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_LISTEN, REPLY_SEND_RESET);
    case EVENT_RESET: return tcp_move(PHASE_LISTEN, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_LISTEN, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_syn_sent(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_SYN_SENT, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_SYN_SENT, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_CROSSED, REPLY_SEND_SYN_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_ESTABLISHED, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_SYN_SENT, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_SYN_SENT, REPLY_SEND_RESET);
    case EVENT_FIN: return tcp_move(PHASE_SYN_SENT, REPLY_QUIET);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_SYN_SENT, REPLY_SEND_RESET);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_SYN_SENT, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_heard(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_HEARD, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_HEARD, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_FIN_WAIT_1, REPLY_SEND_FIN);
    case EVENT_SYN: return tcp_move(PHASE_LISTEN, REPLY_QUIET);
    case EVENT_SYN_ACK: return tcp_move(PHASE_LISTEN, REPLY_QUIET);
    case EVENT_ACK_SYN: return tcp_move(PHASE_ESTABLISHED, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_HEARD, REPLY_SEND_RESET);
    case EVENT_FIN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_HEARD, REPLY_SEND_RESET);
    case EVENT_RESET: return tcp_move(PHASE_LISTEN, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_HEARD, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_crossed(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_CROSSED, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_CROSSED, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_FIN_WAIT_1, REPLY_SEND_FIN);
    case EVENT_SYN: return tcp_move(PHASE_CROSSED, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_ESTABLISHED, REPLY_QUIET);
    case EVENT_ACK_SYN: return tcp_move(PHASE_ESTABLISHED, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_CROSSED, REPLY_SEND_RESET);
    case EVENT_FIN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_CROSSED, REPLY_SEND_RESET);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_CROSSED, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_established(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_ESTABLISHED, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_ESTABLISHED, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_FIN_WAIT_1, REPLY_SEND_FIN);
    case EVENT_SYN: return tcp_move(PHASE_ESTABLISHED, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_ESTABLISHED, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_ESTABLISHED, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_ESTABLISHED, REPLY_SEND_ACK);
    case EVENT_FIN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_ESTABLISHED, REPLY_SEND_ACK);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_ESTABLISHED, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_fin_wait_1(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_FIN_WAIT_1, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_FIN_WAIT_1, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_FIN_WAIT_1, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_FIN_WAIT_1, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_FIN_WAIT_1, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_FIN_WAIT_1, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_FIN_WAIT_2, REPLY_QUIET);
    case EVENT_FIN: return tcp_move(PHASE_CLOSING, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_FIN_WAIT_1, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_fin_wait_2(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_FIN_WAIT_2, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_FIN_WAIT_2, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_FIN_WAIT_2, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_FIN_WAIT_2, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_FIN_WAIT_2, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_FIN_WAIT_2, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_FIN_WAIT_2, REPLY_QUIET);
    case EVENT_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_FIN_WAIT_2, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_close_wait(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_LAST_ACK, REPLY_SEND_FIN);
    case EVENT_SYN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_FIN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_CLOSE_WAIT, REPLY_SEND_ACK);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_CLOSE_WAIT, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_closing(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_CLOSING, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_CLOSING, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_CLOSING, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_CLOSING, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_CLOSING, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_CLOSING, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_QUIET);
    case EVENT_FIN: return tcp_move(PHASE_CLOSING, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_CLOSING, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_last_ack(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_LAST_ACK, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_LAST_ACK, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_LAST_ACK, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_LAST_ACK, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_LAST_ACK, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_LAST_ACK, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_FIN: return tcp_move(PHASE_LAST_ACK, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_LAST_ACK, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

static TcpMove tcp_time_wait(TcpEvent event)
{
    switch (event) {
    case EVENT_ACTIVE_OPEN: return tcp_move(PHASE_TIME_WAIT, REPLY_QUIET);
    case EVENT_PASSIVE_OPEN: return tcp_move(PHASE_TIME_WAIT, REPLY_QUIET);
    case EVENT_CLOSE: return tcp_move(PHASE_TIME_WAIT, REPLY_QUIET);
    case EVENT_SYN: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_SYN_ACK: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_ACK_SYN: return tcp_move(PHASE_TIME_WAIT, REPLY_QUIET);
    case EVENT_ACK_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_QUIET);
    case EVENT_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_FIN_ACK_FIN: return tcp_move(PHASE_TIME_WAIT, REPLY_SEND_ACK);
    case EVENT_RESET: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_EXPIRE: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    case EVENT_GIVE_UP: return tcp_move(PHASE_CLOSED, REPLY_QUIET);
    }
    return tcp_outside;
}

TcpMove tcp_step(TcpPhase phase, TcpEvent event)
{
    switch (phase) {
    case PHASE_CLOSED: return tcp_closed(event);
    case PHASE_LISTEN: return tcp_listening(event);
    case PHASE_SYN_SENT: return tcp_syn_sent(event);
    case PHASE_HEARD: return tcp_heard(event);
    case PHASE_CROSSED: return tcp_crossed(event);
    case PHASE_ESTABLISHED: return tcp_established(event);
    case PHASE_FIN_WAIT_1: return tcp_fin_wait_1(event);
    case PHASE_FIN_WAIT_2: return tcp_fin_wait_2(event);
    case PHASE_CLOSE_WAIT: return tcp_close_wait(event);
    case PHASE_CLOSING: return tcp_closing(event);
    case PHASE_LAST_ACK: return tcp_last_ack(event);
    case PHASE_TIME_WAIT: return tcp_time_wait(event);
    }
    return tcp_outside;
}
