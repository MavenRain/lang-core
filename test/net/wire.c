/* One TCP segment as bytes. The fake net device gives the own address. The
   expected values come from the rules of the design, not from the code under
   test. */
#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE
#include "device.h"
#include "../../src/net/ether_link.c"
#include "../../src/net/ipv4.c"
#include "../../src/net/tcp_wire.c"
#include <sys/mman.h>

#define HEAD 20u
#define LARGEST 1480u
#define WALL 65536u  /* A multiple of the size of a memory page. */
#define WRITE_COUNT 20000u

#define NO_MSS {TCP_MSS_ABSENT, 0}
#define MSS(n) {TCP_MSS_PRESENT, n}

enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, URG = 32 };

static const TcpMss no_mss = NO_MSS;

/* A refused segment leaves these values as they are. */
static const TcpSegment before = {
    {{1}, {2}, {3}, {4}, {5}, {6}, MSS(7)}, own_mac, 8
};

/* The segment of the current row. */
static uint8_t text[LARGEST];
/* No program can read the byte at `wall`. Each segment ends there, so a read
   past the size stops the test. */
static uint8_t *wall;

static unsigned rows, failed;

/* Reports the first failure of each name. */
static void expect(const char *name, int holds)
{
    static const char *last;
    ++rows;
    if (holds) return;
    ++failed;
    if (last != name)
        fprintf(stderr, "wire: row %u: %s\n", rows, name);
    last = name;
}

static void build_wall(void)
{
    uint8_t *room = mmap(NULL, 2 * WALL, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANON, -1, 0);
    REQUIRE(room != MAP_FAILED);
    wall = room + WALL;
    REQUIRE(!mprotect(wall, WALL, PROT_NONE));
}

/* A sum of the words that has no carries. */
static uint32_t words(const uint8_t *byte, size_t size)
{
    uint32_t sum = 0;
    size_t i;
    for (i = 0; i < size; ++i)
        sum += (uint32_t)byte[i] * (i % 2 ? 1 : 256);
    return sum;
}

/* Writes the checksum for a sum that is not 0. */
static void put_sum(uint8_t *at, uint32_t sum)
{
    sum = 65534 - (sum - 1) % 65535;
    at[0] = (uint8_t)(sum / 256);
    at[1] = (uint8_t)(sum % 256);
}

/* The checksum for a target 10.0.0.`host`, a protocol and a TCP length. */
static void seal_as(unsigned host, unsigned protocol, size_t length, size_t size)
{
    uint8_t pseudo[12] = {10, 0, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0};
    pseudo[7] = (uint8_t)host;
    pseudo[9] = (uint8_t)protocol;
    pseudo[10] = (uint8_t)(length / 256);
    pseudo[11] = (uint8_t)(length % 256);
    text[16] = text[17] = 0;
    put_sum(text + 16, words(pseudo, sizeof pseudo) + words(text, size));
}

static void seal(size_t size)
{
    seal_as(1, 6, size, size);
}

/* Writes a correct segment from peer 0. Its data are not zero. */
static size_t draft(unsigned flags, const uint8_t *option, size_t options, size_t data)
{
    static const uint8_t head[HEAD] = {
        0xc0, 0x01, 0x1f, 0x90, 0x81, 0x02, 0x83, 0x04, 0x95, 0x06, 0xa7, 0x08,
        0x00, 0x00, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00
    };
    size_t i, header = HEAD + options, size = header + data;
    memcpy(text, head, HEAD);
    memcpy(text + HEAD, option, options);
    text[12] = (uint8_t)(header / 4 * 16);
    text[13] = (uint8_t)flags;
    for (i = header; i < LARGEST; ++i)
        text[i] = (uint8_t)(i % 251 + 3);
    seal(size);
    return size;
}

static size_t plain(unsigned flags, size_t data)
{
    return draft(flags, text, 0, data);
}

static uint32_t number(size_t at, size_t bytes)
{
    uint32_t value = 0;
    size_t i;
    for (i = 0; i < bytes; ++i)
        value = value * 256 + text[at + i];
    return value;
}

static int is_same_mss(TcpMss a, TcpMss b)
{
    return a.kind == b.kind && (a.kind == TCP_MSS_ABSENT || a.bytes == b.bytes);
}

static int is_same_header(const TcpHeader *a, const TcpHeader *b)
{
    return a->source.number == b->source.number &&
           a->target.number == b->target.number &&
           a->seq.bits == b->seq.bits && a->ack.bits == b->ack.bits &&
           a->flags.bits == b->flags.bits &&
           a->window.bytes == b->window.bytes && is_same_mss(a->mss, b->mss);
}

static int is_same(const TcpSegment *a, const TcpSegment *b)
{
    return is_same_header(&a->header, &b->header) && a->data == b->data &&
           a->size == b->size;
}

static TcpWireRead give(Ipv4Address source, size_t size, TcpSegment *got)
{
    memcpy(wall - size, text, size);
    *got = before;
    return tcp_wire_read(source, wall - size, size, got);
}

static int is_refused(TcpWireRead want, Ipv4Address source, size_t size)
{
    TcpSegment got;
    TcpWireRead verdict = give(source, size, &got);
    return verdict == want && is_same(&got, &before);
}

static int is_accepted(TcpMss mss, size_t header, size_t size)
{
    TcpSegment got, want;
    TcpWireRead verdict = give(peer_ip[0], size, &got);
    want.header.source.number = (uint16_t)number(0, 2);
    want.header.target.number = (uint16_t)number(2, 2);
    want.header.seq.bits = number(4, 4);
    want.header.ack.bits = number(8, 4);
    want.header.flags.bits = text[13] % 64;
    want.header.window.bytes = (uint16_t)number(14, 2);
    want.header.mss = mss;
    want.data = wall - size + header;
    want.size = size - header;
    return verdict == TCP_WIRE_GOOD && is_same(&got, &want);
}

static void bad(const char *name, TcpWireRead want, size_t size)
{
    expect(name, is_refused(want, peer_ip[0], size));
}

static void good(const char *name, size_t header, size_t size)
{
    expect(name, is_accepted(no_mss, header, size));
}

static void sizes(void)
{
    size_t i;
    for (i = 0; i < HEAD; ++i) {
        plain(ACK, 0);
        seal(i);
        bad(i ? "size 1 to 19" : "size 0", TCP_WIRE_SHORT, i);
    }
    for (i = 0; i < LARGEST - HEAD; i += 2)
        good("even size", HEAD, plain(ACK, i));
    for (i = 1; i < LARGEST - HEAD; i += 2)
        good("odd size", HEAD, plain(ACK, i));
    good("largest segment", HEAD, plain(ACK, LARGEST - HEAD));
}

/* All bytes after the header are no-operation options. */
static void offsets(void)
{
    size_t size, offset;
    for (offset = 0; offset < 16; ++offset)
        for (size = HEAD; size < HEAD + 45; ++size) {
            plain(ACK, 0);
            memset(text + HEAD, 1, 45);
            text[12] = (uint8_t)(offset * 16);
            seal(size);
            if (offset < 5)
                bad("offset less than 5", TCP_WIRE_SMALL_OFFSET, size);
            else if (offset * 4 > size)
                bad("offset past the end", TCP_WIRE_LARGE_OFFSET, size);
            else
                good("offset 5 to 15", offset * 4, size);
        }
}

static void sums(void)
{
    static const uint8_t option[4] = {2, 4, 5, 0xb4};
    size_t size = draft(SYN | ACK, option, 4, 9), i;
    for (i = 0; i < size * 8; ++i) {
        text[i / 8] ^= (uint8_t)(1u << i % 8);
        bad(i / 16 == 8 ? "wrong bit in the checksum" :
            i / 8 < HEAD + 4 ? "wrong bit in the header" : "wrong bit in the data",
            TCP_WIRE_CHECKSUM, size);
        text[i / 8] ^= (uint8_t)(1u << i % 8);
    }
    for (i = 0; i < 32; ++i) {
        Ipv4Address source = peer_ip[0];
        source.bits ^= (uint32_t)1 << i;
        expect("wrong source address", is_refused(TCP_WIRE_CHECKSUM, source, size));
    }
    seal_as(9, 6, size, size);
    bad("checksum for another target", TCP_WIRE_CHECKSUM, size);
    seal_as(1, 17, size, size);
    bad("checksum for another protocol", TCP_WIRE_CHECKSUM, size);
    seal_as(1, 6, size - HEAD, size);
    bad("checksum for another length", TCP_WIRE_CHECKSUM, size);
    /* 0 and 65535 are the same number in ones' complement. */
    size = plain(ACK, 2);
    text[20] = text[21] = 0;
    seal(size);
    memcpy(text + 20, text + 16, 2);
    seal(size);
    REQUIRE(!text[16] && !text[17]);
    good("checksum 0", HEAD, size);
    text[16] = text[17] = 0xff;
    good("checksum 65535", HEAD, size);
}

typedef struct {
    const char *name;
    TcpWireRead want;
    unsigned flags;
    TcpMss mss;
    size_t size;
    uint8_t option[12];
} OptionRow;

static const OptionRow option_rows[] = {
    {"no option", TCP_WIRE_GOOD, SYN, NO_MSS, 0, {0}},
    {"no-operation", TCP_WIRE_GOOD, SYN, NO_MSS, 4, {1, 1, 1, 1}},
    {"end of list", TCP_WIRE_GOOD, SYN, NO_MSS, 4, {0, 0, 0, 0}},
    {"end of list as the last byte", TCP_WIRE_GOOD, SYN, NO_MSS, 4, {1, 1, 1, 0}},
    {"bad bytes after the end of list", TCP_WIRE_GOOD, SYN, NO_MSS, 4, {0, 8, 0, 2}},
    {"MSS after the end of list", TCP_WIRE_GOOD, SYN, NO_MSS, 8, {1, 0, 2, 4, 5, 0xb4, 0, 0}},
    {"MSS", TCP_WIRE_GOOD, SYN, MSS(1460), 4, {2, 4, 5, 0xb4}},
    {"MSS with SYN,ACK", TCP_WIRE_GOOD, SYN | ACK, MSS(1460), 4, {2, 4, 5, 0xb4}},
    {"MSS 1", TCP_WIRE_GOOD, SYN, MSS(1), 4, {2, 4, 0, 1}},
    {"MSS 256", TCP_WIRE_GOOD, SYN, MSS(256), 4, {2, 4, 1, 0}},
    {"MSS 65535", TCP_WIRE_GOOD, SYN, MSS(65535), 4, {2, 4, 0xff, 0xff}},
    {"MSS after no-operation", TCP_WIRE_GOOD, SYN, MSS(536), 8, {1, 2, 4, 2, 24, 0, 9, 9}},
    {"MSS after an unknown option", TCP_WIRE_GOOD, SYN, MSS(536), 8, {3, 3, 7, 2, 4, 2, 24, 0}},
    {"two MSS options", TCP_WIRE_GOOD, SYN, MSS(536), 8, {2, 4, 5, 0xb4, 2, 4, 2, 24}},
    {"unknown option", TCP_WIRE_GOOD, SYN, NO_MSS, 4, {3, 3, 7, 1}},
    {"unknown option with no data", TCP_WIRE_GOOD, SYN, NO_MSS, 4, {4, 2, 254, 2}},
    {"MSS as data of an unknown option", TCP_WIRE_GOOD, SYN, NO_MSS, 8, {253, 8, 2, 4, 5, 0xb4, 0, 0}},
    {"unknown option with no SYN", TCP_WIRE_GOOD, ACK, NO_MSS, 12, {1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0}},
    {"MSS with no SYN", TCP_WIRE_GOOD, ACK, NO_MSS, 4, {2, 4, 5, 0xb4}},
    {"no length byte", TCP_WIRE_OPTION_CUT, SYN, NO_MSS, 4, {1, 1, 1, 8}},
    {"MSS with no length byte", TCP_WIRE_OPTION_CUT, SYN, NO_MSS, 4, {1, 1, 1, 2}},
    {"no length byte after an option", TCP_WIRE_OPTION_CUT, SYN, NO_MSS, 4, {3, 3, 7, 3}},
    {"length 0", TCP_WIRE_OPTION_SMALL, SYN, NO_MSS, 4, {8, 0, 1, 1}},
    {"length 1", TCP_WIRE_OPTION_SMALL, SYN, NO_MSS, 4, {8, 1, 1, 1}},
    {"length 0 as the last byte", TCP_WIRE_OPTION_SMALL, SYN, NO_MSS, 4, {1, 1, 8, 0}},
    {"length 0 with no SYN", TCP_WIRE_OPTION_SMALL, ACK, NO_MSS, 4, {8, 0, 1, 1}},
    {"MSS with length 0", TCP_WIRE_OPTION_SMALL, SYN, NO_MSS, 4, {2, 0, 5, 0xb4}},
    {"MSS with length 1", TCP_WIRE_OPTION_SMALL, SYN, NO_MSS, 4, {2, 1, 5, 0xb4}},
    {"length past the end", TCP_WIRE_OPTION_LARGE, SYN, NO_MSS, 4, {8, 5, 1, 1}},
    {"length past the end, not at the start", TCP_WIRE_OPTION_LARGE, SYN, NO_MSS, 4, {1, 8, 4, 1}},
    {"length 255", TCP_WIRE_OPTION_LARGE, SYN, NO_MSS, 4, {8, 255, 1, 1}},
    {"MSS past the end", TCP_WIRE_OPTION_LARGE, SYN, NO_MSS, 4, {1, 2, 4, 5}},
    {"MSS past the end with length 5", TCP_WIRE_OPTION_LARGE, SYN, NO_MSS, 4, {2, 5, 5, 0xb4}},
    {"MSS with length 2", TCP_WIRE_MSS_LENGTH, SYN, NO_MSS, 4, {2, 2, 1, 1}},
    {"MSS with length 3", TCP_WIRE_MSS_LENGTH, SYN, NO_MSS, 4, {2, 3, 5, 1}},
    {"MSS with length 5", TCP_WIRE_MSS_LENGTH, SYN, NO_MSS, 8, {2, 5, 5, 0xb4, 1, 1, 1, 1}},
    {"MSS with length 3 and no SYN", TCP_WIRE_MSS_LENGTH, ACK, NO_MSS, 4, {2, 3, 5, 1}},
    {"MSS 0", TCP_WIRE_MSS_ZERO, SYN, NO_MSS, 4, {2, 4, 0, 0}},
    {"MSS 0 with no SYN", TCP_WIRE_MSS_ZERO, ACK, NO_MSS, 4, {2, 4, 0, 0}},
    {"MSS 0 after a good MSS", TCP_WIRE_MSS_ZERO, SYN, NO_MSS, 8, {2, 4, 5, 0xb4, 2, 4, 0, 0}}
};

/* Each row with no data, and with an odd and an even count of data bytes. */
static void options(void)
{
    static const size_t data[] = {0, 5, 8};
    static uint8_t full[40];
    size_t i, j;
    for (i = 0; i < COUNT(option_rows); ++i)
        for (j = 0; j < COUNT(data); ++j) {
            const OptionRow *r = option_rows + i;
            size_t size = draft(r->flags, r->option, r->size, data[j]);
            expect(r->name, r->want == TCP_WIRE_GOOD
                ? is_accepted(r->mss, HEAD + r->size, size)
                : is_refused(r->want, peer_ip[0], size));
        }
    full[0] = 254;
    full[1] = 40;
    good("one option of 40 bytes", HEAD + 40, draft(SYN, full, 40, 5));
    full[1] = 41;
    bad("one option of 41 bytes", TCP_WIRE_OPTION_LARGE, draft(SYN, full, 40, 5));
}

/* A segment with two faults gets the first one in the order of tcp_wire.h. */
static void orders(void)
{
    static const uint8_t option[4] = {2, 3, 0, 0};
    size_t size = draft(SYN, option, 4, 0);
    text[12] = 0x40;
    seal(size);
    bad("small offset before a bad option", TCP_WIRE_SMALL_OFFSET, size);
    text[16] ^= 1;
    bad("checksum before a small offset", TCP_WIRE_CHECKSUM, size);
    text[12] = 0x70;
    seal(size);
    bad("large offset before a bad option", TCP_WIRE_LARGE_OFFSET, size);
    text[17] ^= 1;
    bad("checksum before a large offset", TCP_WIRE_CHECKSUM, size);
    bad("size before the checksum", TCP_WIRE_SHORT, 19);
}

static void fields(void)
{
    static const TcpFlag flag[] = {
        TCP_FLAG_FIN, TCP_FLAG_SYN, TCP_FLAG_RST, TCP_FLAG_PSH, TCP_FLAG_ACK, TCP_FLAG_URG
    };
    TcpSegment got, want = {
        {{49153}, {8080}, {2164425476u}, {2500241160u}, {24}, {64240}, NO_MSS}, NULL, 5
    };
    size_t size = plain(PSH | ACK, 5), i;
    TcpWireRead verdict = give(peer_ip[0], size, &got);
    want.data = wall - 5;
    expect("each field", verdict == TCP_WIRE_GOOD && is_same(&got, &want));
    for (i = 0; i < 16 * 8; ++i) {
        if (i / 16 == 6) continue;
        plain(ACK, 5);
        memset(text, 0, 12);
        memset(text + 14, 0, 2);
        text[i / 8] = (uint8_t)(1u << i % 8);
        seal(size);
        good("one bit of a field", HEAD, size);
    }
    for (i = 0; i < COUNT(flag); ++i) {
        verdict = give(peer_ip[0], plain(1u << i, 5), &got);
        expect("one flag", verdict == TCP_WIRE_GOOD && got.header.flags.bits == flag[i] &&
                           got.header.flags.bits == 1u << i && got.size == 5);
    }
    for (i = 0; i < 64; ++i)
        good("a set of flags", HEAD, plain((unsigned)i, 5));
    for (i = 0; i < 64; ++i) {
        plain(ACK, 5);
        text[12] = (uint8_t)(text[12] + i % 16);
        text[13] = (uint8_t)(text[13] + i / 16 * 64);
        seal(size);
        verdict = give(peer_ip[0], size, &got);
        expect("reserved bits", verdict == TCP_WIRE_GOOD && got.header.flags.bits == ACK &&
                                got.data == wall - 5 && got.size == 5);
    }
    for (i = 0; i < 8; ++i) {
        plain(ACK | URG, 5);
        text[18] = i % 2 ? 0xff : 0;
        text[19] = (uint8_t)i;
        seal(size);
        good("URG with a pointer", HEAD, size);
    }
    text[13] = ACK;
    seal(size);
    good("a pointer with no URG", HEAD, size);
}

/* What the TCP code sees when a frame arrives. */
static struct {
    unsigned count;
    TcpWireRead verdict;
    TcpSegment segment;
    uint8_t data[LARGEST];
} heard;

void tcp_receive(LinkAddress hardware, Ipv4Address source, const uint8_t *data, size_t size)
{
    (void)hardware;
    ++heard.count;
    heard.verdict = tcp_wire_read(source, data, size, &heard.segment);
    if (heard.verdict == TCP_WIRE_GOOD)
        memcpy(heard.data, heard.segment.data, heard.segment.size);
}

/* One frame through the link layer and the IPv4 layer. It has padding. */
static void frames(void)
{
    uint8_t frame[60] = {
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x40, 0x00, 0x40, 0x06,
        0x00, 0x00, 0x0a, 0x00, 0x00, 0x02, 0x0a, 0x00, 0x00, 0x01
    };
    size_t size = plain(PSH | ACK, 5);
    put_sum(frame + 24, words(frame + 14, 20));
    memcpy(frame + 34, text, size);
    frame[59] = 0xee;
    arrive(frame, sizeof frame, sizeof frame, SOLO5_R_OK);
    link_poll(at(0));
    expect("a segment in a frame", heard.count == 1 && heard.verdict == TCP_WIRE_GOOD &&
        heard.segment.header.source.number == 49153 && heard.segment.size == 5 &&
        !memcmp(heard.data, text + HEAD, 5));
}

/* The frame that the device must get. */
static uint8_t wanted[DEVICE_FRAME];

static void put(size_t place, uint32_t value, size_t bytes)
{
    size_t i;
    for (i = bytes; i; --i, value /= 256)
        text[place + i - 1] = (uint8_t)(value % 256);
}

static size_t head_of(TcpMss mss)
{
    return mss.kind == TCP_MSS_PRESENT ? HEAD + 4 : HEAD;
}

/* Writes the segment that must come from a header. The sum of the two addresses
   is the same in the two directions, so `seal` is correct here too. */
static size_t lay(TcpHeader header, size_t data)
{
    size_t head = head_of(header.mss), size = head + data, i;
    put(0, header.source.number, 2);
    put(2, header.target.number, 2);
    put(4, header.seq.bits, 4);
    put(8, header.flags.bits & ACK ? header.ack.bits : 0, 4);
    put(12, (uint32_t)(head * 1024 + header.flags.bits), 2);
    put(14, header.window.bytes, 2);
    put(18, 0, 2);
    if (header.mss.kind == TCP_MSS_PRESENT)
        put(HEAD, 0x02040000u + header.mss.bytes, 4);
    for (i = head; i < size; ++i)
        text[i] = (uint8_t)(i % 251 + 3);
    seal(size);
    return size;
}

/* Puts the segment of `text` in the frame that takes it from us to peer 0. */
static size_t enclose(size_t size)
{
    static const uint8_t head[34] = {
        0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x40, 0x06,
        0x00, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02
    };
    memset(wanted, 0, sizeof wanted);
    memcpy(wanted, head, sizeof head);
    wanted[16] = (uint8_t)((size + 20) / 256);
    wanted[17] = (uint8_t)((size + 20) % 256);
    put_sum(wanted + 24, words(wanted + 14, 20));
    memcpy(wanted + 34, text, size);
    return size < 26 ? 60 : size + 34;
}

/* Sends a header with the data of `text`. The transmit buffer is dirty first. */
static int is_sent(TcpHeader header, size_t data, const uint8_t *frame, size_t size)
{
    LinkAddress hardware;
    memcpy(hardware.byte, mac_a, sizeof mac_a);
    memset(link_payload(), 0xee, LINK_PAYLOAD);
    written = 0;
    memcpy(tcp_wire_data(header.mss), text + head_of(header.mss), data);
    tcp_wire_send(hardware, peer_ip[0], header, data);
    return written == 1 && sent_size[0] == size && !memcmp(sent[0], frame, size);
}

typedef struct {
    const char *name;
    TcpHeader header;
    size_t data;
} WriteRow;

static const WriteRow write_rows[] = {
    {"write SYN with MSS", {{8080}, {49153}, {7}, {0}, {SYN}, {64240}, MSS(1460)}, 0},
    {"write SYN with no MSS", {{8080}, {49153}, {7}, {0}, {SYN}, {64240}, NO_MSS}, 0},
    {"write SYN,ACK with MSS", {{8080}, {49153}, {7}, {9}, {SYN | ACK}, {64240}, MSS(1460)}, 0},
    {"write MSS 1", {{8080}, {49153}, {7}, {0}, {SYN}, {64240}, MSS(1)}, 0},
    {"write MSS 65535", {{8080}, {49153}, {7}, {0}, {SYN}, {64240}, MSS(65535)}, 0},
    {"write ACK with window 2", {{8080}, {49153}, {7}, {9}, {ACK}, {2}, NO_MSS}, 0},
    {"write the largest data", {{8080}, {49153}, {7}, {9}, {ACK}, {2}, NO_MSS}, 1460},
    {"write the largest data with MSS", {{8080}, {49153}, {7}, {0}, {SYN}, {2}, MSS(536)}, 1456},
    {"write PSH,ACK with odd data", {{8080}, {49153}, {7}, {9}, {PSH | ACK}, {2}, NO_MSS}, 77},
    {"write PSH,ACK with even data", {{8080}, {49153}, {7}, {9}, {PSH | ACK}, {2}, NO_MSS}, 78},
    {"write odd data after MSS", {{8080}, {49153}, {7}, {9}, {SYN | ACK}, {2}, MSS(1460)}, 77},
    {"write an ACK number with no ACK flag", {{8080}, {49153}, {7}, {9}, {RST}, {0}, NO_MSS}, 0},
    {"write an ACK number with SYN only", {{8080}, {49153}, {7}, {9}, {SYN}, {2}, MSS(1460)}, 0},
    {"write the largest fields", {{65535}, {65535}, {0xffffffffu}, {0xffffffffu}, {63}, {65535}, MSS(65535)}, 9},
    {"write all fields 0", {{0}, {0}, {0}, {0}, {0}, {0}, NO_MSS}, 0}
};

/* From us to peer 0: SYN, SEQ 0x01020304, window 64240, MSS 1460. */
static const uint8_t syn_frame[60] = {
    0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x40, 0x00, 0x40, 0x06, 0x26, 0xca,
    0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
    0x1f, 0x90, 0xc0, 0x01, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x60, 0x02, 0xfa, 0xf0, 0xa5, 0x9b, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x00, 0x00
};

/* PSH,ACK, SEQ 0x01020305, ACK 0x0a0b0c0d, window 2 and the data "A". */
static const uint8_t byte_frame[60] = {
    0x52, 0x54, 0x00, 0xaa, 0xbb, 0x02, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x29, 0x00, 0x00, 0x40, 0x00, 0x40, 0x06, 0x26, 0xcd,
    0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
    0x1f, 0x90, 0xc0, 0x01, 0x01, 0x02, 0x03, 0x05, 0x0a, 0x0b, 0x0c, 0x0d,
    0x50, 0x18, 0x00, 0x02, 0x61, 0x16, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00
};

static void writes(void)
{
    static const TcpHeader syn = {
        {8080}, {49153}, {0x01020304u}, {0}, {SYN}, {64240}, MSS(1460)
    };
    static const TcpHeader byte = {
        {8080}, {49153}, {0x01020305u}, {0x0a0b0c0du}, {PSH | ACK}, {2}, NO_MSS
    };
    size_t i, size;
    expect("write the bytes of a SYN", is_sent(syn, 0, syn_frame, sizeof syn_frame));
    text[HEAD] = 'A';
    expect("write the bytes of 1 data byte", is_sent(byte, 1, byte_frame, sizeof byte_frame));
    for (i = 0; i < COUNT(write_rows); ++i) {
        const WriteRow *r = write_rows + i;
        size = enclose(lay(r->header, r->data));
        expect(r->name, is_sent(r->header, r->data, wanted, size));
    }
    /* A frame with 6 data bytes is the first one with no padding. */
    for (i = 0; i < 9; ++i) {
        size = enclose(lay(byte, i));
        expect("write short data", is_sent(byte, i, wanted, size));
    }
}

/* The option rules again, one option for each call. */
static TcpWireRead walk(const uint8_t *at_option, size_t left, TcpMss *mss)
{
    unsigned kind = left ? at_option[0] : 0, length = left > 1 ? at_option[1] : 0;
    if (!kind) return TCP_WIRE_GOOD;
    if (kind == 1) return walk(at_option + 1, left - 1, mss);
    if (left == 1) return TCP_WIRE_OPTION_CUT;
    if (length < 2) return TCP_WIRE_OPTION_SMALL;
    if (length > left) return TCP_WIRE_OPTION_LARGE;
    if (kind == 2 && length != 4) return TCP_WIRE_MSS_LENGTH;
    if (kind == 2 && !at_option[2] && !at_option[3]) return TCP_WIRE_MSS_ZERO;
    if (kind == 2) {
        mss->kind = TCP_MSS_PRESENT;
        mss->bytes = (uint16_t)(at_option[2] * 256 + at_option[3]);
    }
    return walk(at_option + length, left - length, mss);
}

static void floods(void)
{
    unsigned i, j, seen[TCP_WIRE_MSS_ZERO + 1] = {0};
    for (i = 0; i < FUZZ_COUNT; ++i) {
        uint8_t option[40];
        size_t count = 4 * draw(11), size;
        unsigned flags = draw(256);
        TcpMss mss = NO_MSS;
        TcpWireRead want;
        for (j = 0; j < sizeof option; ++j) {
            unsigned below = draw(8) ? 5 : 256;
            option[j] = (uint8_t)draw(below);
        }
        size = draft(flags, option, count, draw(20));
        want = walk(option, count, &mss);
        ++seen[want];
        REQUIRE(want == TCP_WIRE_GOOD
            ? is_accepted(flags & SYN ? mss : no_mss, HEAD + count, size)
            : is_refused(want, peer_ip[0], size));
    }
    REQUIRE(seen[TCP_WIRE_GOOD] > FUZZ_COUNT / 10);
    for (i = TCP_WIRE_OPTION_CUT; i < COUNT(seen); ++i)
        REQUIRE(seen[i] > FUZZ_COUNT / 1000);
    printf("wire: %u segments accepted, %u refused\n", seen[TCP_WIRE_GOOD],
           FUZZ_COUNT - seen[TCP_WIRE_GOOD]);
}

static TcpHeader draw_header(void)
{
    TcpHeader header = {{0}, {0}, {0}, {0}, {0}, {0}, NO_MSS};
    unsigned has_mss = draw(2);
    header.source.number = (uint16_t)draw(65536);
    header.target.number = (uint16_t)draw(65536);
    header.seq.bits = draw(0xffffffffu);
    header.ack.bits = draw(0xffffffffu);
    header.flags.bits = (uint8_t)draw(64);
    header.window.bytes = (uint16_t)draw(65536);
    if (has_mss && header.flags.bits & SYN) {
        header.mss.kind = TCP_MSS_PRESENT;
        header.mss.bytes = (uint16_t)(1 + draw(65535));
    }
    return header;
}

/* Each frame has the expected bytes, and tcp_wire_read gives the header back. */
static void write_floods(void)
{
    unsigned i, options = 0;
    for (i = 0; i < WRITE_COUNT; ++i) {
        TcpHeader header = draw_header();
        TcpSegment got, want;
        unsigned is_short = draw(4);
        size_t head = head_of(header.mss), j;
        size_t data = draw(is_short ? 30 : (uint32_t)(LARGEST - head + 1));
        size_t size = lay(header, data);
        for (j = head; j < size; ++j)
            text[j] = (uint8_t)draw(256);
        seal(size);
        REQUIRE(is_sent(header, data, wanted, enclose(size)));
        want.header = header;
        want.header.ack.bits = header.flags.bits & ACK ? header.ack.bits : 0;
        want.data = sent[0] + 34 + head;
        want.size = data;
        got = before;
        REQUIRE(tcp_wire_read(peer_ip[0], sent[0] + 34, size, &got) == TCP_WIRE_GOOD);
        REQUIRE(is_same(&got, &want));
        options += header.mss.kind == TCP_MSS_PRESENT;
    }
    REQUIRE(options > WRITE_COUNT / 10);
    printf("wire: %u segments sent, %u with MSS\n", WRITE_COUNT, options);
}

int main(void)
{
    start();
    build_wall();
    sizes();
    offsets();
    sums();
    options();
    orders();
    fields();
    frames();
    writes();
    printf("wire: %u rows, %u failed\n", rows, failed);
    if (failed) return 1;
    floods();
    write_floods();
    return 0;
}
