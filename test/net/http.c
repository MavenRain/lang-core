/* The rows of the HTTP reader. Each request comes whole and in small pieces,
   and the only endpoint is /ask. This file has the name of the source, so the
   path is complete. */
#include "http.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEXT(text) text, sizeof text - 1
#define LINE "POST /ask HTTP/1.1\r\n"
#define LINE_1_0 "POST /ask HTTP/1.0\r\n"
#define HOST_A "Host: a\r\n"
#define LENGTH_19 "Content-Length: 19\r\n"
#define BODY_19 "[\"1\",\"2\",\"3\",\"255\"]"
#define GOOD_HEAD LINE HOST_A LENGTH_19 "\r\n"
#define GOOD GOOD_HEAD BODY_19
#define CHUNKED "Transfer-Encoding: chunked\r\n"
#define CODED "Transfer-Encoding: gzip, chunked\r\n"

#define DIGITS "0123456789"
#define LETTERS "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
#define NAME_BYTES DIGITS LETTERS "!#$%&'*+-.^_`|~"
#define HOST_BYTES DIGITS LETTERS "-._~!$&'()*+,;="

/* The answers that are not a status. The last two are faults of http_take and
   http_route. */
enum { NOT_COMPLETE = 0, WRONG_COUNT = -1, WRONG_STEP = -2 };

typedef struct {
    const char *name, *text;
    size_t size;
    int want;
} RequestRow;

static unsigned rows, failures;
static HttpRequest request;

static void print_name(const char *name) {
    for (; *name; name++) {
        if (*name >= ' ' && *name <= '~') putchar(*name);
        else printf("\\x%02x", (unsigned)(uint8_t)*name);
    }
}

static void row(const char *group, const char *name, long got, long want) {
    rows++;
    if (got != want) {
        failures++;
        printf("http: row %s: ", group);
        print_name(name);
        printf(": %ld, not %ld\n", got, want);
    }
}

/* A copy of the exact size, so a sanitizer sees a read after the end. */
static size_t give(const char *bytes, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    size_t used;
    if (!copy) exit(2);
    memcpy(copy, bytes, size);
    used = http_take(&request, copy, size);
    free(copy);
    return used;
}

static int routed(void) {
    int found = request.path_size == 4 && !memcmp(request.line + request.path, "/ask", 4);
    HttpStatus status = http_route(&request, found ? HTTP_PATH : HTTP_NO_PATH);
    int good = status == HTTP_OK ? request.step == HTTP_NEEDS_BODY
                                 : request.step == HTTP_REFUSED && request.status == status;
    return good ? (int)status : WRONG_STEP;
}

static int answer_of(HttpStep step) {
    return step == HTTP_REFUSED ? (int)request.status : step == HTTP_HAS_BODY ? 200 : NOT_COMPLETE;
}

static int takes_more(HttpStep step) {
    return step == HTTP_EMPTY || step == HTTP_NEEDS_HEAD || step == HTTP_NEEDS_BODY;
}

/* The status of the answer: 200 for a complete request. */
static int served(const char *text, size_t size, size_t piece, size_t *taken) {
    http_begin(&request);
    *taken = 0;
    while (*taken < size && takes_more(request.step)) {
        size_t most = size - *taken < piece ? size - *taken : piece;
        size_t used = give(text + *taken, most);
        if (used > most || (used < most && takes_more(request.step))) return WRONG_COUNT;
        *taken += used;
        if (request.step == HTTP_HAS_HEAD) {
            int status = give("x", 1) ? WRONG_COUNT : routed();
            if (status != 200) return status;
        }
    }
    if (!takes_more(request.step) && give("x", 1)) return WRONG_COUNT;
    return answer_of(request.step);
}

static void request_row(const char *group, const char *name, const char *text, size_t size, int want) {
    static const size_t pieces[] = {1, 2, 7};
    size_t i, whole, taken;
    row(group, name, served(text, size, size, &whole), want);
    for (i = 0; i < sizeof pieces / sizeof pieces[0]; i++) {
        row(group, name, served(text, size, pieces[i], &taken), want);
        row("bytes that pieces take", name, (long)taken, (long)whole);
    }
}

static void table_rows(const char *group, const RequestRow *table, size_t count) {
    size_t i;
    for (i = 0; i < count; i++) request_row(group, table[i].name, table[i].text, table[i].size, table[i].want);
}

#define TABLE_ROWS(group, table) table_rows(group, table, sizeof table / sizeof table[0])

/* The headers and the body are good. */
#define LINE_ROW(line, want) {line, TEXT(line "\r\n" HOST_A LENGTH_19 "\r\n" BODY_19), want}

static const RequestRow line_rows[] = {
    LINE_ROW("POST /ask HTTP/1.1", 200),
    LINE_ROW("POST /ask HTTP/1.0", 200),
    LINE_ROW("POST /ask HTTP/1.2", 200),
    LINE_ROW("POST /ask HTTP/1.9", 200),
    LINE_ROW("\r\nPOST /ask HTTP/1.1", 200),
    LINE_ROW("\r\n\r\nPOST /ask HTTP/1.1", 400),
    LINE_ROW("\r\n POST /ask HTTP/1.1", 400),
    LINE_ROW("POST http://b:80/ask HTTP/1.1", 200),
    LINE_ROW("POST HTTP://b/ask HTTP/1.1", 200),
    LINE_ROW("POST http://b:/ask HTTP/1.1", 200),
    LINE_ROW("POST http://[::1]:80/ask HTTP/1.1", 200),
    LINE_ROW("POST http:///ask HTTP/1.1", 400),
    LINE_ROW("POST http://u@b/ask HTTP/1.1", 400),
    LINE_ROW("POST http://b:x/ask HTTP/1.1", 400),
    LINE_ROW("POST http://[::1/ask HTTP/1.1", 400),
    LINE_ROW("POST http://[::ffff:1.2.3.4]/ask HTTP/1.1", 200),
    LINE_ROW("POST http://[.]/ask HTTP/1.1", 400),
    LINE_ROW("POST http://[1:2]:80/ask HTTP/1.1", 400),
    LINE_ROW("CONNECT [::1]:80 HTTP/1.1", 404),
    LINE_ROW("CONNECT [1.1]:80 HTTP/1.1", 400),
    LINE_ROW("POST http:/ask HTTP/1.1", 400),
    LINE_ROW("POST https://b/ask HTTP/1.1", 400),
    LINE_ROW("POST ask HTTP/1.1", 400),
    LINE_ROW("POST b:80 HTTP/1.1", 400),
    LINE_ROW("POST /ask#x HTTP/1.1", 400),
    LINE_ROW("POST http://b/ask#x HTTP/1.1", 400),
    LINE_ROW("POST * HTTP/1.1", 400),
    LINE_ROW("CONNECT * HTTP/1.1", 404),
    LINE_ROW("CONNECT b:x HTTP/1.1", 400),
    LINE_ROW("OPTIONS b:80 HTTP/1.1", 400),
    LINE_ROW("OPTIONS ** HTTP/1.1", 400),
    LINE_ROW("OPTIONS * HTTP/1.1", 404),
    LINE_ROW("CONNECT b:80 HTTP/1.1", 404),
    LINE_ROW("POST /ask?x HTTP/1.1", 404),
    LINE_ROW("POST /%61sk HTTP/1.1", 404),
    LINE_ROW("POST /ASK HTTP/1.1", 404),
    LINE_ROW("POST /as HTTP/1.1", 404),
    LINE_ROW("POST /askk HTTP/1.1", 404),
    LINE_ROW("POST //ask HTTP/1.1", 404),
    LINE_ROW("POST http://b HTTP/1.1", 404),
    LINE_ROW("POST http://b?x HTTP/1.1", 404),
    LINE_ROW("POST http://b?/ask HTTP/1.1", 404),
    LINE_ROW("GET /ask HTTP/1.1", 405),
    LINE_ROW("HEAD /ask HTTP/1.1", 405),
    LINE_ROW("PUT /ask HTTP/1.1", 405),
    LINE_ROW("DELETE /ask HTTP/1.1", 405),
    LINE_ROW("CONNECT /ask HTTP/1.1", 405),
    LINE_ROW("OPTIONS /ask HTTP/1.1", 405),
    LINE_ROW("TRACE /ask HTTP/1.1", 405),
    LINE_ROW("PATCH /ask HTTP/1.1", 405),
    LINE_ROW("GET http://b/ask HTTP/1.1", 405),
    LINE_ROW("post /ask HTTP/1.1", 501),
    LINE_ROW("ASK /ask HTTP/1.1", 501),
    LINE_ROW("POS /ask HTTP/1.1", 501),
    LINE_ROW("GETS /ask HTTP/1.1", 501),
    LINE_ROW("P@ST /ask HTTP/1.1", 400),
    LINE_ROW("POST", 400),
    LINE_ROW("POST ", 400),
    LINE_ROW("POST /ask", 400),
    LINE_ROW("POST /ask ", 400),
    LINE_ROW("POST  HTTP/1.1", 400),
    LINE_ROW("POST /ask HTTP/2.0", 400),
    LINE_ROW("POST /ask HTTP/0.9", 400),
    LINE_ROW("POST /ask HTTP/1.10", 400),
    LINE_ROW("POST /ask HTTP/1.", 400),
    LINE_ROW("POST /ask HTTP/1", 400),
    LINE_ROW("POST /ask http/1.1", 400),
    LINE_ROW("POST  /ask HTTP/1.1", 400),
    LINE_ROW("POST /ask  HTTP/1.1", 400),
    LINE_ROW("POST /ask HTTP/1.1 ", 400),
    LINE_ROW(" POST /ask HTTP/1.1", 400),
    LINE_ROW("POST\t/ask HTTP/1.1", 400),
    LINE_ROW("POST /ask\tHTTP/1.1", 400),
    LINE_ROW("POST /ask HTTP/1.1\t", 400),
    LINE_ROW("POST /ask\nHTTP/1.1", 400),
    LINE_ROW("POST /ask\rHTTP/1.1", 400),
    LINE_ROW("POST /ask HTTP/1.1\r", 400),
    {"line, LF with no CR", TEXT("POST /ask HTTP/1.1\n" HOST_A LENGTH_19 "\r\n" BODY_19), 400},
    {"line, CR with no LF", TEXT("POST /ask HTTP/1.1\r" HOST_A LENGTH_19 "\r\n" BODY_19), 400},
    {"LF before the line", TEXT("\n" GOOD), 400},
    {"CR before the line", TEXT("\r" GOOD), 400},
};

/* The request line and the body are good. */
#define HEADER_ROW(lines, want) {lines, TEXT(LINE lines "\r\n" BODY_19), want}
#define ROW_1_0(lines, want) {"1.0, " lines, TEXT(LINE_1_0 lines "\r\n" BODY_19), want}

static const RequestRow header_rows[] = {
    HEADER_ROW(LENGTH_19 HOST_A, 200),
    HEADER_ROW(HOST_A LENGTH_19 "Content-Type: text/plain\r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "X:\r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "X: \t \r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "X: a\tb\r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "X: \x80\xff\r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "X: a\r\nX: a\r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "Hos: b\r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "Hosts: b\r\n", 200),
    HEADER_ROW(HOST_A LENGTH_19 "X\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 ": a\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 ":\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 "X : a\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 "X\t: a\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 "X Y: a\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 " X: a\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 "X: a\r\n b\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 "X: a\r\n\tb: c\r\n", 400),
    HEADER_ROW(" " HOST_A LENGTH_19, 400),
    HEADER_ROW(" \r\n" HOST_A LENGTH_19, 400),
    HEADER_ROW("Host : a\r\n" LENGTH_19, 400),
    HEADER_ROW(HOST_A LENGTH_19 "X: a\nY: b\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 "X: a\rY: b\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 "X: a\r\r\n", 400),
    {"head, LF with no CR", TEXT(LINE HOST_A LENGTH_19 "\n" BODY_19), 400},
    {"head, CR with no LF", TEXT(LINE HOST_A LENGTH_19 "\r" BODY_19), 400},
};

/* The faults of `Host` do not depend on the version. */
#define HOST_ROW(lines, want) HEADER_ROW(lines LENGTH_19, want), ROW_1_0(lines LENGTH_19, want)

static const RequestRow host_rows[] = {
    HEADER_ROW(LENGTH_19, 400),
    ROW_1_0(LENGTH_19, 200),
    {"1.2, no Host", TEXT("POST /ask HTTP/1.2\r\n" LENGTH_19 "\r\n" BODY_19), 400},
    {"absolute target, no Host", TEXT("POST http://b/ask HTTP/1.1\r\n" LENGTH_19 "\r\n" BODY_19), 400},
    {"absolute target, bad Host", TEXT("POST http://b/ask HTTP/1.1\r\nHost: a:x\r\n" LENGTH_19 "\r\n" BODY_19), 400},
    HOST_ROW("HOST: a\r\n", 200),
    HOST_ROW("Host:a\r\n", 200),
    HOST_ROW("Host: \t a \t \r\n", 200),
    HOST_ROW("Host: a.b-c:8080\r\n", 200),
    HOST_ROW("Host: a:\r\n", 200),
    HOST_ROW("Host: a%2Fb\r\n", 200),
    HOST_ROW("Host: a%2F\r\n", 200),
    HOST_ROW("Host: [::1]\r\n", 200),
    HOST_ROW("Host: [::1]:80\r\n", 200),
    HOST_ROW("Host: [::ffff:1.2.3.4]\r\n", 200),
    HOST_ROW(HOST_A HOST_A, 400),
    HOST_ROW(HOST_A "Host: b\r\n", 400),
    HOST_ROW("Host:\r\n", 400),
    HOST_ROW("Host: \t\r\n", 400),
    HOST_ROW("Host: a b\r\n", 400),
    HOST_ROW("Host: a, b\r\n", 400),
    HOST_ROW("Host: a:x\r\n", 400),
    HOST_ROW("Host: a:80x\r\n", 400),
    HOST_ROW("Host: a:80:80\r\n", 400),
    HOST_ROW("Host: :80\r\n", 400),
    HOST_ROW("Host: u@a\r\n", 400),
    HOST_ROW("Host: a/b\r\n", 400),
    HOST_ROW("Host: a%2\r\n", 400),
    HOST_ROW("Host: a%\r\n", 400),
    HOST_ROW("Host: a%g0\r\n", 400),
    HOST_ROW("Host: a%0g\r\n", 400),
    HOST_ROW("Host: ::1\r\n", 400),
    HOST_ROW("Host: [\r\n", 400),
    HOST_ROW("Host: []\r\n", 400),
    HOST_ROW("Host: [::1\r\n", 400),
    HOST_ROW("Host: [::1]a\r\n", 400),
    HOST_ROW("Host: [::1]:x\r\n", 400),
    HOST_ROW("Host: a[::1]\r\n", 400),
};

#define ADDRESS_ROW(address, want) HOST_ROW("Host: [" address "]\r\n", want)

static const RequestRow address_rows[] = {
    ADDRESS_ROW("::", 200),
    ADDRESS_ROW("::1", 200),
    ADDRESS_ROW("1::", 200),
    ADDRESS_ROW("1::2", 200),
    ADDRESS_ROW("0000::0", 200),
    ADDRESS_ROW("ABCD:ef01::1", 200),
    ADDRESS_ROW("1:2:3:4:5:6:7:8", 200),
    ADDRESS_ROW("1:2:3:4:5:6:7::", 200),
    ADDRESS_ROW("::2:3:4:5:6:7:8", 200),
    ADDRESS_ROW("1:2:3::5:6:7:8", 200),
    ADDRESS_ROW("1:2:3:4:5:6:1.2.3.4", 200),
    ADDRESS_ROW("1:2:3:4:5::1.2.3.4", 200),
    ADDRESS_ROW("::1.2.3.4", 200),
    ADDRESS_ROW("::ffff:1.2.3.4", 200),
    ADDRESS_ROW("::0.0.0.0", 200),
    ADDRESS_ROW("::255.0.10.199", 200),
    ADDRESS_ROW("1", 400),
    ADDRESS_ROW("1:2", 400),
    ADDRESS_ROW("1:2:3:4:5:6:7", 400),
    ADDRESS_ROW("1:2:3:4:5:6:7:8:9", 400),
    ADDRESS_ROW("1:2:3:4:5:6:7::8", 400),
    ADDRESS_ROW("1:2:3:4:5:6:7:8::", 400),
    ADDRESS_ROW("::1:2:3:4:5:6:7:8", 400),
    ADDRESS_ROW("1::2::3", 400),
    ADDRESS_ROW("::1::", 400),
    ADDRESS_ROW(":", 400),
    ADDRESS_ROW(":::", 400),
    ADDRESS_ROW("::::", 400),
    ADDRESS_ROW("1:::2", 400),
    ADDRESS_ROW(":1::2", 400),
    ADDRESS_ROW("1::2:", 400),
    ADDRESS_ROW(":2:3:4:5:6:7:8", 400),
    ADDRESS_ROW(":1:2:3:4:5:6:7:8", 400),
    ADDRESS_ROW("1:2:3:4:5:6:7:", 400),
    ADDRESS_ROW("1:2:3:4:5:6:7:8:", 400),
    ADDRESS_ROW("12345::", 400),
    ADDRESS_ROW("::12345", 400),
    ADDRESS_ROW("::00001", 400),
    ADDRESS_ROW("g::", 400),
    ADDRESS_ROW("::g", 400),
    ADDRESS_ROW("fe80::1%25a", 400),
    ADDRESS_ROW("v1.a", 400),
    ADDRESS_ROW("a", 400),
    ADDRESS_ROW(".", 400),
    ADDRESS_ROW("1.1", 400),
    ADDRESS_ROW("1.2.3.4", 400),
    ADDRESS_ROW("1:2:3:4:5:1.2.3.4", 400),
    ADDRESS_ROW("1:2:3:4:5:6:7:1.2.3.4", 400),
    ADDRESS_ROW("1:2:3:4:5:6::1.2.3.4", 400),
    ADDRESS_ROW("1.2.3.4::", 400),
    ADDRESS_ROW("1.2.3.4::1", 400),
    ADDRESS_ROW("::1.2.3.4:5", 400),
    ADDRESS_ROW("::1.2.3.4:", 400),
    ADDRESS_ROW("::1.2.3", 400),
    ADDRESS_ROW("::1.2.3.4.5", 400),
    ADDRESS_ROW("::1.2.3.", 400),
    ADDRESS_ROW("::.1.2.3", 400),
    ADDRESS_ROW("::1..2.3", 400),
    ADDRESS_ROW("::1.2.3.4.", 400),
    ADDRESS_ROW("::1.2.3.256", 400),
    ADDRESS_ROW("::256.2.3.4", 400),
    ADDRESS_ROW("::1.2.3.999", 400),
    ADDRESS_ROW("::1.2.3.1000", 400),
    ADDRESS_ROW("::1.2.3.4294967297", 400),
    ADDRESS_ROW("::1.2.3.18446744073709551617", 400),
    ADDRESS_ROW("::1.2.3.04", 400),
    ADDRESS_ROW("::00.2.3.4", 400),
    ADDRESS_ROW("::1.2.3.a", 400),
    ADDRESS_ROW("::1.2.3.-4", 400),
};

static const RequestRow length_rows[] = {
    HEADER_ROW(HOST_A "content-length:19\r\n", 200),
    HEADER_ROW(HOST_A "CONTENT-LENGTH: \t19\t \r\n", 200),
    HEADER_ROW(HOST_A "Content-Length: 0019\r\n", 200),
    HEADER_ROW(HOST_A "Content-Length: 000000000000000000000000000019\r\n", 200),
    HEADER_ROW(HOST_A "Content-Length: 18\r\n", 200),
    HEADER_ROW(HOST_A "Content-Length: 1\r\n", 200),
    HEADER_ROW(HOST_A "Content-Length: 20\r\n", 0),
    HEADER_ROW(HOST_A "Content-Length: 8192\r\n", 0),
    HEADER_ROW(HOST_A "Content-Length: 8193\r\n", 413),
    HEADER_ROW(HOST_A "Content-Length: 9000\r\n", 413),
    HEADER_ROW(HOST_A "Content-Length: 81920\r\n", 413),
    HEADER_ROW(HOST_A "Content-Length: 4294967315\r\n", 413),
    HEADER_ROW(HOST_A "Content-Length: 18446744073709551635\r\n", 413),
    HEADER_ROW(HOST_A "Content-Length: 340282366920938463463374607431768211475\r\n", 413),
    HEADER_ROW(HOST_A, 400),
    ROW_1_0(HOST_A, 400),
    HEADER_ROW(HOST_A "Content-Length: 0\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: 000\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length:\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: +19\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: -1\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: 1x\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: 0x13\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: 1 9\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: 19, 19\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: 8193x\r\n", 400),
    HEADER_ROW(HOST_A LENGTH_19 LENGTH_19, 400),
    HEADER_ROW(HOST_A LENGTH_19 "Content-Length: 18\r\n", 400),
    HEADER_ROW(HOST_A "Content-Length: 0\r\n" LENGTH_19, 400),
};

static const RequestRow coding_rows[] = {
    HEADER_ROW(HOST_A CHUNKED, 411),
    HEADER_ROW(HOST_A "transfer-encoding:Chunked\r\n", 411),
    HEADER_ROW(HOST_A "Transfer-Encoding: , chunked ,\r\n", 411),
    HEADER_ROW(HOST_A CODED, 501),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip,chunked\r\n", 501),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip, br, CHUNKED\r\n", 501),
    HEADER_ROW(HOST_A "Transfer-Encoding: a;b=c, chunked\r\n", 501),
    HEADER_ROW(HOST_A "Transfer-Encoding: a ; b=c, chunked\r\n", 501),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip;a=\"x,y\", chunked\r\n", 501),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip;a=\"x\\\",y\", chunked\r\n", 501),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip;a=\"x\", chunked;b=\"y\"\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip;a=\"x, chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip;a=\"x\\\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: \"gzip\", chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: chunk\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: chunkedx\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: chunked;a=b\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: chunked;a=b, chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: chunked, chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: chunked, gzip\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip, chunked, chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: chunked, gzip, chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: gz ip, chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: ;b=c, chunked\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding:\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: ,\r\n", 400),
    HEADER_ROW(HOST_A CHUNKED LENGTH_19, 400),
    HEADER_ROW(HOST_A LENGTH_19 CHUNKED, 400),
    HEADER_ROW(HOST_A CODED LENGTH_19, 400),
    HEADER_ROW(HOST_A LENGTH_19 CODED, 400),
    HEADER_ROW(HOST_A LENGTH_19 "Transfer-Encoding: gzip\r\n", 400),
    HEADER_ROW(HOST_A "Transfer-Encoding: gzip\r\n" CHUNKED, 400),
    HEADER_ROW(HOST_A CHUNKED CHUNKED, 400),
    ROW_1_0(HOST_A CHUNKED, 400),
    ROW_1_0(HOST_A CODED, 400),
    ROW_1_0(HOST_A LENGTH_19 CHUNKED, 400),
};

/* Two faults: the first test of the status table decides. */
#define PAIR_ROW(line, lines, want) {line ", " lines, TEXT(line "\r\n" lines "\r\n"), want}
#define LARGE "Content-Length: 8193\r\n"

static const RequestRow pair_rows[] = {
    PAIR_ROW("POST /no HTTP/1.1", HOST_A "Content-Length:\r\n", 400),
    PAIR_ROW("post /ask HTTP/2.0", HOST_A LENGTH_19, 400),
    PAIR_ROW("POST /no HTTP/2.0", HOST_A LENGTH_19, 400),
    PAIR_ROW("GET /ask HTTP/2.0", HOST_A LENGTH_19, 400),
    PAIR_ROW("POST /ask HTTP/2.0", HOST_A CODED, 400),
    PAIR_ROW("POST /ask HTTP/2.0", HOST_A CHUNKED, 400),
    PAIR_ROW("POST /ask HTTP/2.0", HOST_A LARGE, 400),
    PAIR_ROW("post /ask HTTP/1.1", LENGTH_19, 400),
    PAIR_ROW("POST /no HTTP/1.1", LENGTH_19, 400),
    PAIR_ROW("GET /ask HTTP/1.1", LENGTH_19, 400),
    PAIR_ROW("POST /ask HTTP/1.1", CODED, 400),
    PAIR_ROW("POST /ask HTTP/1.1", CHUNKED, 400),
    PAIR_ROW("POST /ask HTTP/1.1", LARGE, 400),
    PAIR_ROW("post /ask HTTP/1.1", HOST_A LENGTH_19 "X\r\n", 400),
    PAIR_ROW("POST /no HTTP/1.1", HOST_A LENGTH_19 "X\r\n", 400),
    PAIR_ROW("GET /ask HTTP/1.1", HOST_A LENGTH_19 "X\r\n", 400),
    PAIR_ROW("post /no HTTP/1.1", HOST_A LENGTH_19, 501),
    PAIR_ROW("post /ask HTTP/1.1", HOST_A CODED, 501),
    PAIR_ROW("post /ask HTTP/1.1", HOST_A CHUNKED, 501),
    PAIR_ROW("post /ask HTTP/1.1", HOST_A LARGE, 501),
    PAIR_ROW("post /ask HTTP/1.1", HOST_A, 501),
    PAIR_ROW("GET /no HTTP/1.1", HOST_A LENGTH_19, 404),
    PAIR_ROW("POST /no HTTP/1.1", HOST_A CODED, 404),
    PAIR_ROW("POST /no HTTP/1.1", HOST_A CHUNKED, 404),
    PAIR_ROW("POST /no HTTP/1.1", HOST_A LARGE, 404),
    PAIR_ROW("POST /no HTTP/1.1", HOST_A, 404),
    PAIR_ROW("GET /ask HTTP/1.1", HOST_A CODED, 405),
    PAIR_ROW("GET /ask HTTP/1.1", HOST_A CHUNKED, 405),
    PAIR_ROW("GET /ask HTTP/1.1", HOST_A LARGE, 405),
    PAIR_ROW("GET /ask HTTP/1.1", HOST_A, 405),
};

/* Requests that are too long for a table. */
static char built[40000];
static size_t built_size;

static void add_bytes(const char *text, size_t size) {
    memcpy(built + built_size, text, size);
    built_size += size;
}

static void add(const char *text) {
    add_bytes(text, strlen(text));
}

static void repeat(char byte, size_t count) {
    memset(built + built_size, byte, count);
    built_size += count;
}

static void built_row(const char *name, int want) {
    request_row("long request", name, built, built_size, want);
    built_size = 0;
}

/* The number of bytes up to the one that shows the fault. */
static void place_row(const char *name, int want, size_t place) {
    size_t taken;
    served(built, built_size, built_size, &taken);
    row("place", name, (long)taken, (long)place);
    built_row(name, want);
}

static void target_row(const char *name, const char *method, size_t target, const char *version, int want) {
    add(method);
    add(" /");
    repeat('a', target - 1);
    add(version);
    add("\r\n" HOST_A LENGTH_19 "\r\n" BODY_19);
    built_row(name, want);
}

static void long_line_rows(void) {
    target_row("target of 241", "POST", 241, " HTTP/1.1", 404);
    target_row("target of 242", "POST", 242, " HTTP/1.1", 404);
    target_row("target of 243", "POST", 243, " HTTP/1.1", 414);
    target_row("target of 251", "POST", 251, " HTTP/1.1", 414);
    target_row("target of 252", "POST", 252, " HTTP/1.1", 414);
    target_row("target of 9000", "POST", 9000, " HTTP/1.1", 414);
    target_row("target of 242, long version", "POST", 242, " HTTP/1.11", 400);
    target_row("OPTIONS, target of 239", "OPTIONS", 239, " HTTP/1.1", 404);
    target_row("OPTIONS, target of 240", "OPTIONS", 240, " HTTP/1.1", 414);
    target_row("post, target of 243", "post", 243, " HTTP/1.1", 501);
    add("POST /ask HTTP/1.1");
    repeat('1', 239);
    add("\r\n" HOST_A LENGTH_19 "\r\n" BODY_19);
    place_row("239 more digits", 400, 257);
    repeat('a', 257);
    place_row("257 letters", 501, 257);
    repeat('a', 256);
    add("\r\n");
    place_row("256 letters", 400, 258);
    repeat('a', 248);
    add(" http://\r\n");
    place_row("248 letters, then http://", 400, 258);
    repeat('a', 243);
    add(" /ask HTTP/1.1\r\n");
    place_row("243 letters, then a request", 501, 257);
    add("POST /");
    repeat('a', 292);
    repeat(0, 1);
    place_row("292 letters, then NUL", 414, 257);
    add("POST /");
    repeat('a', 300);
    add("\r\nX\r\n\r\n");
    place_row("long target, bad header", 414, 257);
}

static void bad_byte_rows(void) {
    static const struct { const char *name; char byte; } last[] = {
        {"byte 257 is NUL", 0}, {"byte 257 is LF", '\n'}, {"byte 257 is a tab", '\t'},
        {"byte 257 is 0x7f", 0x7f}, {"byte 257 is 0x80", (char)0x80},
    };
    size_t i;
    for (i = 0; i < sizeof last / sizeof last[0]; i++) {
        add("POST /");
        repeat('a', 250);
        repeat(last[i].byte, 1);
        place_row(last[i].name, 400, 257);
    }
    add("POST /");
    repeat('a', 250);
    add("\ra");
    place_row("byte 257 is a CR with no LF", 400, 258);
    repeat((char)0x80, 300);
    place_row("300 bytes of 0x80", 400, 1);
    add("POST /a");
    repeat(0, 1);
    repeat('a', 300);
    place_row("NUL, then 300 letters", 400, 8);
    add("POST /ask\r");
    repeat('a', 300);
    place_row("CR, then 300 letters", 400, 11);
}

static void add_head(const char *lines, char byte, size_t count) {
    add(LINE);
    add(lines);
    add("X:");
    repeat(byte, count);
    add("\r\n");
}

static void head_rows(void) {
    add_head(HOST_A LENGTH_19, 'a', 7996);
    add("\r\n" BODY_19);
    built_row("header of 8000", 200);
    add_head(HOST_A LENGTH_19, 'a', 8159);
    add("\r\n" BODY_19);
    built_row("header lines of 8192", 200);
    add_head(HOST_A LENGTH_19, 'a', 8160);
    add("\r\n" BODY_19);
    place_row("header lines of 8193", 400, 20 + 8193);
    add_head("", 'a', 8192 - 29 - 4);
    add(HOST_A LENGTH_19 "\r\n" BODY_19);
    built_row("header lines of 8192, the long one first", 200);
    add_head("", 'a', 8193 - 29 - 4);
    add(HOST_A LENGTH_19 "\r\n" BODY_19);
    place_row("header lines of 8193, the long one first", 400, 20 + 8193);
    add_head(HOST_A LENGTH_19, 'a', 20000);
    place_row("header of 20000", 400, 20 + 8193);
    add_head("", 'a', 8188);
    add("\r\n");
    place_row("header lines of 8192, no Host", 400, 20 + 8192 + 2);
    add_head("", 'a', 8188);
    add("Y");
    place_row("header lines of 8192, then a name", 400, 20 + 8193);
    add_head("", 'a', 8188);
    add("\ra");
    place_row("header lines of 8192, then CR with no LF", 400, 20 + 8192 + 2);
}

static void place_rows(void) {
    add("\r\n\r\n" GOOD);
    place_row("two empty lines", 400, 4);
    add(" " GOOD);
    place_row("space first", 400, 1);
    add("POST /ask HTTP/1.1\n" HOST_A);
    place_row("LF with no CR", 400, 19);
    add("POST /ask HTTP/2.0\r\n" HOST_A);
    place_row("version 2.0", 400, 20);
    add(LINE "X: a\x01" "b\r\n");
    place_row("control byte in a value", 400, 25);
    add(LINE "X\r\n" HOST_A);
    place_row("no colon", 400, 23);
    add(LINE LENGTH_19 "\r\n" BODY_19);
    place_row("no Host", 400, 42);
    add("GET /ask HTTP/1.1\r\n" HOST_A LENGTH_19 "\r\n" BODY_19);
    place_row("GET", 405, 50);
    add(LINE HOST_A LARGE "\r\n" BODY_19);
    place_row("large body", 413, 53);
    add(GOOD "more bytes");
    place_row("bytes after the body", 200, 70);
    add(GOOD GOOD);
    place_row("two requests", 200, 70);
}

/* Each row counts the byte values that give the wrong answer at one place.
   `good` has the values that give `want`. All others give 400. */
static void byte_row(const char *name, const char *before, const char *after, const char *good, int want) {
    int c, wrong = 0;
    for (c = 0; c < 256; c++) {
        size_t taken;
        add(before);
        repeat((char)c, 1);
        add(after);
        wrong += served(built, built_size, 1, &taken) != (c && strchr(good, c) ? want : 400);
        built_size = 0;
    }
    row("byte values", name, wrong, 0);
}

/* The values from `first` to `last` after the text. */
static void range(char *text, int first, int last) {
    size_t size = strlen(text);
    for (; first <= last; first++) text[size++] = (char)first;
    text[size] = 0;
}

static void byte_rows(void) {
    static const char rest[] = " HTTP/1.1\r\n" HOST_A LENGTH_19 "\r\n" BODY_19;
    char target[256] = "", value[256] = "\t";
    range(target, '!', '"');
    range(target, '$', '~');
    range(value, ' ', '~');
    range(value, 0x80, 0xff);
    byte_row("method", "POST", " /ask HTTP/1.1\r\n" HOST_A LENGTH_19 "\r\n" BODY_19, NAME_BYTES, 501);
    byte_row("target", "POST /ask", rest, target, 404);
    byte_row("version", "POST /ask HTTP/1.", "\r\n" HOST_A LENGTH_19 "\r\n" BODY_19, DIGITS, 200);
    byte_row("name", LINE HOST_A LENGTH_19 "X", "Y: a\r\n\r\n" BODY_19, NAME_BYTES ":", 200);
    byte_row("value", LINE HOST_A LENGTH_19 "X: a", "b\r\n\r\n" BODY_19, value, 200);
    byte_row("host", LINE "Host: a", "b\r\n" LENGTH_19 "\r\n" BODY_19, HOST_BYTES, 200);
    byte_row("first of host", LINE "Host: ", "x\r\n" LENGTH_19 "\r\n" BODY_19, HOST_BYTES " \t", 200);
    byte_row("last of host", LINE "Host: x", "\r\n" LENGTH_19 "\r\n" BODY_19, HOST_BYTES ": \t", 200);
    byte_row("address", LINE "Host: [::1", "1]\r\n" LENGTH_19 "\r\n" BODY_19, DIGITS "abcdefABCDEF:", 200);
    byte_row("port", LINE "Host: a:8", "0\r\n" LENGTH_19 "\r\n" BODY_19, DIGITS, 200);
    byte_row("length", LINE HOST_A "Content-Length: 1", "9\r\n\r\n" BODY_19, DIGITS, NOT_COMPLETE);
}

/* The head and the body are complete at their last byte and not before. */
static void cut_rows(void) {
    static const char text[] = "\r\n" GOOD;
    size_t head = sizeof "\r\n" GOOD_HEAD - 1, size = sizeof text - 1, i, taken;
    for (i = 0; i <= size; i++) {
        char name[24];
        HttpStep want = i <= 2 ? HTTP_EMPTY : i < head ? HTTP_NEEDS_HEAD : i < size ? HTTP_NEEDS_BODY : HTTP_HAS_BODY;
        snprintf(name, sizeof name, "%u bytes", (unsigned)i);
        row("cut", name, served(text, i, i, &taken), i < size ? NOT_COMPLETE : 200);
        row("step at the cut", name, request.step, want);
        row("cut, single bytes", name, served(text, i, 1, &taken), i < size ? NOT_COMPLETE : 200);
        row("step at the cut, single bytes", name, request.step, want);
    }
}

static void piece_rows(void) {
    size_t piece, taken;
    for (piece = 1; piece < sizeof GOOD; piece++) {
        char name[24];
        snprintf(name, sizeof name, "%u", (unsigned)piece);
        row("pieces of", name, served(TEXT(GOOD), piece, &taken), 200);
        row("body from pieces of", name, memcmp(request.text, BODY_19, 19), 0);
    }
}

static void path_row(const char *name, const char *text, size_t size, const char *path) {
    size_t taken;
    served(text, size, size, &taken);
    row("path", name, request.path_size == strlen(path) &&
                      !memcmp(request.line + request.path, path, strlen(path)), 1);
}

static void field_rows(void) {
    size_t taken;
    row("good request", "answer", served(TEXT(GOOD), 1, &taken), 200);
    row("good request", "method", request.method, HTTP_POST);
    row("good request", "version", request.version, HTTP_1_1);
    row("good request", "host", request.host, HTTP_HOST);
    row("good request", "framing", request.framing, HTTP_LENGTH);
    row("good request", "expect", request.expect, HTTP_NO_EXPECT);
    row("good request", "length", (long)request.length, 19);
    row("good request", "used", (long)request.used, 19);
    row("good request", "body", memcmp(request.text, BODY_19, 19), 0);
    path_row("origin form", TEXT(GOOD), "/ask");
    path_row("absolute form", TEXT("POST http://b:80/ask HTTP/1.1\r\n" HOST_A LENGTH_19 "\r\n"), "/ask");
    path_row("query", TEXT("POST /ask?x HTTP/1.1\r\n" HOST_A LENGTH_19 "\r\n"), "/ask?x");
    served(TEXT(LINE_1_0 LENGTH_19 "\r\n" BODY_19), 1, &taken);
    row("1.0 request", "version", request.version, HTTP_1_0);
    row("1.0 request", "host", request.host, HTTP_NO_HOST);
}

static void body_rows(void) {
    size_t taken, i, wrong = 0;
    add(LINE HOST_A "Content-Length: 8192\r\n\r\n");
    for (i = 0; i < 8192; i++) repeat((char)(i * 7), 1);
    row("body of 8192", "answer", served(built, built_size, 536, &taken), 200);
    for (i = 0; i < 8192; i++) wrong += request.text[i] != (char)(i * 7);
    row("body of 8192", "wrong bytes", (long)wrong, 0);
    built_row("body of 8192", 200);
    add(LINE HOST_A "Content-Length: 8192\r\n\r\n");
    repeat('a', 8191);
    built_row("body of 8191, length of 8192", NOT_COMPLETE);
}

/* http_take stops after the head and after the body. */
static void stop_rows(void) {
    static const char text[] = GOOD "more";
    size_t head = sizeof GOOD_HEAD - 1;
    http_begin(&request);
    row("stops", "bytes of the head", (long)give(text, sizeof text - 1), (long)head);
    row("stops", "has a head", request.step, HTTP_HAS_HEAD);
    row("stops", "before the route", (long)give(text + head, 23), 0);
    row("stops", "route", http_route(&request, HTTP_PATH), 200);
    row("stops", "needs a body", request.step, HTTP_NEEDS_BODY);
    row("stops", "bytes of the body", (long)give(text + head, 23), 19);
    row("stops", "has a body", request.step, HTTP_HAS_BODY);
    row("stops", "after the body", (long)give(text, 4), 0);
    http_begin(&request);
    row("stops", "no byte", (long)give(text, 0), 0);
    row("stops", "empty", request.step, HTTP_EMPTY);
}

typedef struct {
    const char *name, *text;
    size_t size;
    HttpExpect want;
} ExpectRow;

#define EXPECT_ROW(line, header, want) {line header, TEXT(line HOST_A LENGTH_19 header "\r\n\r\n" BODY_19), want}

static void expect_rows(void) {
    static const ExpectRow table[] = {
        EXPECT_ROW(LINE, "Expect: 100-continue", HTTP_CONTINUE),
        EXPECT_ROW(LINE, "Expect: 100-Continue", HTTP_CONTINUE),
        EXPECT_ROW(LINE, "expect: 100-continue", HTTP_CONTINUE),
        EXPECT_ROW(LINE, "EXPECT: 100-continue", HTTP_CONTINUE),
        EXPECT_ROW("POST /ask HTTP/1.2\r\n", "Expect: 100-continue", HTTP_CONTINUE),
        EXPECT_ROW(LINE, "Expect: x", HTTP_NO_EXPECT),
        EXPECT_ROW(LINE, "Expect: ", HTTP_NO_EXPECT),
        EXPECT_ROW(LINE, "Expect: 100-continued", HTTP_NO_EXPECT),
        EXPECT_ROW(LINE_1_0, "Expect: 100-continue", HTTP_NO_EXPECT),
    };
    size_t i, taken;
    for (i = 0; i < sizeof table / sizeof table[0]; i++) {
        row("Expect, answer", table[i].name, served(table[i].text, table[i].size, 1, &taken), 200);
        row("Expect", table[i].name, request.expect, table[i].want);
    }
}

typedef struct {
    const char *name;
    HttpStatus status;
    size_t length;
    const char *want;
} ResponseRow;

#define NO_BODY "Content-Length: 0\r\nConnection: close\r\n\r\n"
#define JSON_TYPE "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "

static void response_rows(void) {
    static const ResponseRow table[] = {
        {"200, longest", HTTP_OK, 8192, JSON_TYPE "8192\r\nConnection: close\r\n\r\n"},
        {"200, 2 bytes", HTTP_OK, 2, JSON_TYPE "2\r\nConnection: close\r\n\r\n"},
        {"200, 10 bytes", HTTP_OK, 10, JSON_TYPE "10\r\nConnection: close\r\n\r\n"},
        {"400", HTTP_BAD, 0, "HTTP/1.1 400 Bad Request\r\n" NO_BODY},
        {"404", HTTP_NOT_FOUND, 0, "HTTP/1.1 404 Not Found\r\n" NO_BODY},
        {"405", HTTP_NOT_ALLOWED, 0, "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\n" NO_BODY},
        {"411", HTTP_NO_LENGTH, 0, "HTTP/1.1 411 Length Required\r\n" NO_BODY},
        {"413", HTTP_LARGE, 0, "HTTP/1.1 413 Content Too Large\r\n" NO_BODY},
        {"414", HTTP_LONG_TARGET, 0, "HTTP/1.1 414 URI Too Long\r\n" NO_BODY},
        {"500", HTTP_STOPPED, 0, "HTTP/1.1 500 Internal Server Error\r\n" NO_BODY},
        {"501", HTTP_NOT_BUILT, 0, "HTTP/1.1 501 Not Implemented\r\n" NO_BODY},
        {"500 with the length of an answer", HTTP_STOPPED, 9000, "HTTP/1.1 500 Internal Server Error\r\n" NO_BODY},
    };
    size_t i, longest = 0;
    for (i = 0; i < sizeof table / sizeof table[0]; i++) {
        char out[HTTP_OUT];
        size_t size = http_response(table[i].status, table[i].length, out);
        row("response size", table[i].name, (long)size, (long)strlen(table[i].want));
        row("response", table[i].name, size == strlen(table[i].want) && !memcmp(out, table[i].want, size), 1);
        longest = size > longest ? size : longest;
    }
    row("response size", "longest", (long)longest, 92);
}

int main(void) {
    TABLE_ROWS("request line", line_rows);
    TABLE_ROWS("header", header_rows);
    TABLE_ROWS("Host", host_rows);
    TABLE_ROWS("address", address_rows);
    TABLE_ROWS("Content-Length", length_rows);
    TABLE_ROWS("Transfer-Encoding", coding_rows);
    TABLE_ROWS("two faults", pair_rows);
    long_line_rows();
    bad_byte_rows();
    head_rows();
    place_rows();
    byte_rows();
    cut_rows();
    piece_rows();
    field_rows();
    body_rows();
    stop_rows();
    expect_rows();
    response_rows();
    if (failures) {
        printf("http: %u of %u rows failed\n", failures, rows);
        return 1;
    }
    printf("http: %u RFC 9112 framing and smuggling rows ok\n", rows);
    return 0;
}
