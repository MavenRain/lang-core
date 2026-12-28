#include "http.h"
#include <stdio.h>
#include <string.h>

#ifndef UNIT_NO_SERVER
#define HTTP_GROUPS 8u /* The groups of an IPv6 address. */

/* A part of the request line or of a header line. */
typedef struct {
    const char *bytes;
    size_t size;
} HttpText;

/* `text` holds each header line. */
typedef char http_sizes[HTTP_HEAD <= JSON_CAP ? 1 : -1];

void http_begin(HttpRequest *r)
{
    memset(r, 0, sizeof *r);
}

static void http_refuse(HttpRequest *r, HttpStatus status)
{
    r->step = HTTP_REFUSED;
    r->status = status;
}

static int http_among(char byte, const char *set)
{
    while (*set && *set != byte)
        ++set;
    return *set != 0;
}

static int http_digit(char byte)
{
    return byte >= '0' && byte <= '9';
}

static char http_lower(char byte)
{
    return byte >= 'A' && byte <= 'Z' ? (char)(byte + ('a' - 'A')) : byte;
}

static int http_plain(char byte)
{
    char low = http_lower(byte);
    return http_digit(byte) || (low >= 'a' && low <= 'z');
}

static int http_hex(char byte)
{
    return http_digit(byte) || http_among(http_lower(byte), "abcdef");
}

static int http_name_byte(char byte)
{
    return http_plain(byte) || http_among(byte, "!#$%&'*+-.^_`|~");
}

static int http_host_byte(char byte)
{
    return http_plain(byte) || http_among(byte, "-._~!$&'()*+,;=");
}

/* An empty text passes. */
static int http_all(HttpText t, int (*test)(char))
{
    size_t i = 0;
    while (i < t.size && test(t.bytes[i]))
        ++i;
    return i == t.size;
}

static int http_token(HttpText t)
{
    return t.size && http_all(t, http_name_byte);
}

/* The place of the first `byte`, or the size. */
static size_t http_find(HttpText t, char byte)
{
    size_t i = 0;
    while (i < t.size && t.bytes[i] != byte)
        ++i;
    return i;
}

/* The same for a comma, but not in a quoted text. */
static size_t http_find_comma(HttpText t)
{
    int quoted = 0;
    size_t i = 0;
    while (i < t.size && (quoted || t.bytes[i] != ',')) {
        if (t.bytes[i] == '"')
            quoted = !quoted;
        i += quoted && t.bytes[i] == '\\' && i + 1 < t.size ? 2 : 1;
    }
    return i;
}

static HttpText http_until(HttpText t, size_t end)
{
    return (HttpText){t.bytes, end};
}

static HttpText http_from(HttpText t, size_t start)
{
    return (HttpText){t.bytes + start, t.size - start};
}

/* The first `size` bytes. `rest` moves after the byte that follows them, or to
   the end. */
static HttpText http_split(HttpText *rest, size_t size)
{
    HttpText head = http_until(*rest, size);
    *rest = http_from(*rest, size < rest->size ? size + 1 : size);
    return head;
}

static HttpText http_cut(HttpText *rest, char byte)
{
    return http_split(rest, http_find(*rest, byte));
}

static HttpText http_trim(HttpText t)
{
    while (t.size && http_among(t.bytes[0], " \t"))
        t = http_from(t, 1);
    while (t.size && http_among(t.bytes[t.size - 1], " \t"))
        --t.size;
    return t;
}

static int http_same(HttpText t, const char *want)
{
    return t.size == strlen(want) && !memcmp(t.bytes, want, t.size);
}

/* `want` has no capital letter. */
static int http_like(HttpText t, const char *want)
{
    size_t i = 0;
    if (t.size != strlen(want))
        return 0;
    while (i < t.size && http_lower(t.bytes[i]) == want[i])
        ++i;
    return i == t.size;
}

/* A number from 0 to 255 with no leading zero. */
static int http_octet(HttpText t)
{
    unsigned value = 0;
    size_t i;
    if (!t.size || t.size > 3 || !http_all(t, http_digit) || (t.size > 1 && t.bytes[0] == '0'))
        return 0;
    for (i = 0; i < t.size; ++i)
        value = value * 10 + (unsigned)(t.bytes[i] - '0');
    return value <= 255;
}

/* Four numbers with `.` between them. */
static int http_ipv4(HttpText t)
{
    size_t dots = 0;
    for (;;) {
        size_t size = http_find(t, '.');
        if (!http_octet(http_until(t, size)))
            return 0;
        if (size == t.size)
            return dots == 3;
        t = http_from(t, size + 1);
        ++dots;
    }
}

/* The count of the groups: 1 to 4 hex digits, with `:` between them. An IPv4
   address at the end of the full address is 2 groups. A fault gives a count
   that is too high. */
static size_t http_groups(HttpText t, int at_end)
{
    size_t count = 0;
    for (;;) {
        size_t size = http_find(t, ':');
        HttpText group = http_until(t, size);
        int last = size == t.size;
        if (last && at_end && http_ipv4(group))
            return count + 2;
        if (!size || size > 4 || !http_all(group, http_hex))
            return HTTP_GROUPS + 1;
        ++count;
        if (last)
            return count;
        t = http_from(t, size + 1);
    }
}

/* An IPv6 address. `::` can be there one time, for one group or more. */
static int http_address(HttpText t)
{
    size_t gap = 0;
    while (gap + 1 < t.size && (t.bytes[gap] != ':' || t.bytes[gap + 1] != ':'))
        ++gap;
    if (gap + 1 < t.size) {
        HttpText left = http_until(t, gap), right = http_from(t, gap + 2);
        return (left.size ? http_groups(left, 0) : 0) +
               (right.size ? http_groups(right, 1) : 0) < HTTP_GROUPS;
    }
    return http_groups(t, 1) == HTTP_GROUPS;
}

/* The bytes of the host at the start of the text: a name that can have %XX,
   or an IPv6 address in `[ ]`. 0: no host. */
static size_t http_host_size(HttpText t)
{
    size_t i = 0;
    if (t.size && t.bytes[0] == '[') {
        HttpText inner = http_from(t, 1);
        size_t size = http_find(inner, ']');
        return size < inner.size && http_address(http_until(inner, size)) ? size + 2 : 0;
    }
    for (;;) {
        if (i < t.size && http_host_byte(t.bytes[i]))
            ++i;
        else if (t.size - i > 2 && t.bytes[i] == '%' && http_hex(t.bytes[i + 1]) &&
                 http_hex(t.bytes[i + 2]))
            i += 3;
        else
            return i;
    }
}

/* HOST or HOST:PORT. The port can be empty. */
static int http_authority(HttpText t)
{
    size_t size = http_host_size(t);
    HttpText port = http_from(t, size);
    return size && (!port.size ||
                    (port.bytes[0] == ':' && http_all(http_from(port, 1), http_digit)));
}

static HttpMethod http_method(HttpText t)
{
    static const char *const known[] = {"GET", "HEAD", "PUT", "DELETE", "CONNECT",
                                        "OPTIONS", "TRACE", "PATCH"};
    size_t i;
    if (http_same(t, "POST"))
        return HTTP_POST;
    for (i = 0; i < sizeof known / sizeof known[0]; ++i)
        if (http_same(t, known[i]))
            return HTTP_KNOWN_METHOD;
    return HTTP_UNKNOWN_METHOD;
}

/* The path of a good target. `bytes` is NULL for a fault. The path of
   `http://a` is empty. */
static HttpText http_path(HttpText method, HttpText target)
{
    HttpText none = {NULL, 0};
    if (!target.size || http_find(target, '#') < target.size)
        return none;
    if (target.bytes[0] == '/')
        return target;
    if (target.size >= 7 && http_like(http_until(target, 7), "http://")) {
        HttpText rest = http_from(target, 7);
        size_t path = http_find(rest, '/'), query = http_find(rest, '?');
        size_t size = query < path ? query : path;
        return http_authority(http_until(rest, size)) ? http_from(rest, size) : none;
    }
    if (http_same(method, "CONNECT"))
        return http_authority(target) ? target : none;
    return http_same(method, "OPTIONS") && http_same(target, "*") ? target : none;
}

static int http_version(HttpRequest *r, HttpText t)
{
    if (t.size != 8 || memcmp(t.bytes, "HTTP/1.", 7) || !http_digit(t.bytes[7]))
        return 0;
    r->version = t.bytes[7] == '0' ? HTTP_1_0 : HTTP_1_1;
    return 1;
}

static void http_end_line(HttpRequest *r)
{
    HttpText line = {r->line, --r->line_used};
    HttpText method = http_cut(&line, ' ');
    HttpText target = http_cut(&line, ' ');
    HttpText path = http_path(method, target);
    if (!http_token(method) || !path.bytes || !http_version(r, line)) {
        http_refuse(r, HTTP_BAD);
        return;
    }
    r->method = http_method(method);
    r->path = (size_t)(path.bytes - r->line);
    r->path_size = path.size;
}

/* The status at byte 257. 10 is two spaces and the version. */
static HttpStatus http_long(const HttpRequest *r)
{
    HttpText line = {r->line, HTTP_LINE};
    HttpText method = http_cut(&line, ' ');
    HttpText target = http_cut(&line, ' ');
    if (http_method(method) == HTTP_UNKNOWN_METHOD)
        return HTTP_NOT_BUILT;
    return method.size + target.size + 10 > HTTP_LINE ? HTTP_LONG_TARGET : HTTP_BAD;
}

/* One empty line can come before the request. Its LF stays in `line` until the
   request replaces it, so a second empty line is a fault. */
static void http_empty_line(HttpRequest *r)
{
    if (r->line[1] == '\n')
        http_refuse(r, HTTP_BAD);
    r->line[1] = '\n';
    r->line_used = 0;
}

/* `line_used` counts the CR, but `line` has no room for it after 256 bytes.
   The test for a bad byte comes first. */
static void http_line_byte(HttpRequest *r, uint8_t byte)
{
    size_t n = r->line_used;
    int after_cr = n > HTTP_LINE || (n && r->line[n - 1] == '\r');
    int bad = after_cr ? byte != '\n'
                       : (byte < ' ' && byte != '\r') || byte > '~' || (!n && byte == ' ');
    if (bad)
        http_refuse(r, HTTP_BAD);
    else if (after_cr && n == 1)
        http_empty_line(r);
    else if (after_cr)
        http_end_line(r);
    else if (n == HTTP_LINE && byte != '\r')
        http_refuse(r, http_long(r));
    else {
        if (n < HTTP_LINE)
            r->line[n] = (char)byte;
        ++r->line_used;
        if (byte != '\r')
            r->step = HTTP_NEEDS_HEAD;
    }
}

/* The length stops at JSON_CAP + 1, so a long number does not overflow. */
static int http_length(HttpRequest *r, HttpText value)
{
    size_t i;
    if (r->framing != HTTP_NO_BODY || !value.size || !http_all(value, http_digit))
        return 0;
    r->framing = HTTP_LENGTH;
    for (i = 0; i < value.size; ++i) {
        r->length = r->length * 10 + (size_t)(value.bytes[i] - '0');
        if (r->length > JSON_CAP)
            r->length = JSON_CAP + 1;
    }
    return 1;
}

/* `chunked` must be the last coding, one time and with no parameter. */
static int http_coding(HttpRequest *r, HttpText list)
{
    int chunked = 0, coded = 0;
    if (r->framing != HTTP_NO_BODY || r->version == HTTP_1_0)
        return 0;
    while (list.size) {
        HttpText item = http_trim(http_split(&list, http_find_comma(list)));
        HttpText name = http_trim(http_until(item, http_find(item, ';')));
        if (!item.size)
            continue;
        if (chunked || !http_token(name))
            return 0;
        chunked = http_like(name, "chunked");
        if (chunked && name.size != item.size)
            return 0;
        coded |= !chunked;
    }
    r->framing = coded ? HTTP_CODED : HTTP_CHUNKED;
    return chunked;
}

static int http_host(HttpRequest *r, HttpText value)
{
    if (r->host == HTTP_HOST || !http_authority(value))
        return 0;
    r->host = HTTP_HOST;
    return 1;
}

static int http_header(HttpRequest *r, HttpText line)
{
    int colon = http_find(line, ':') < line.size;
    HttpText name = http_cut(&line, ':');
    HttpText value = http_trim(line);
    if (!colon || !http_token(name))
        return 0;
    if (http_like(name, "host"))
        return http_host(r, value);
    if (http_like(name, "content-length"))
        return http_length(r, value);
    if (http_like(name, "transfer-encoding"))
        return http_coding(r, value);
    if (http_like(name, "expect") && r->version == HTTP_1_1 && http_like(value, "100-continue"))
        r->expect = HTTP_CONTINUE;
    return 1;
}

static void http_end_head(HttpRequest *r)
{
    r->used = 0;
    if (r->version == HTTP_1_1 && r->host == HTTP_NO_HOST)
        http_refuse(r, HTTP_BAD);
    else
        r->step = HTTP_HAS_HEAD;
}

/* The empty line does not count in `head`. */
static void http_header_byte(HttpRequest *r, uint8_t byte)
{
    size_t n = r->used;
    int after_cr = n && r->text[n - 1] == '\r';
    int bad = after_cr ? byte != '\n'
                       : (byte < ' ' && byte != '\r' && byte != '\t') || byte == 0x7f;
    if (bad) {
        http_refuse(r, HTTP_BAD);
        return;
    }
    if (after_cr && n == 1) {
        http_end_head(r);
        return;
    }
    r->head += n || byte != '\r';
    if (r->head > HTTP_HEAD)
        http_refuse(r, HTTP_BAD);
    else if (!after_cr)
        r->text[r->used++] = (char)byte;
    else {
        r->used = 0;
        if (!http_header(r, (HttpText){r->text, n - 1}))
            http_refuse(r, HTTP_BAD);
    }
}

static size_t http_body(HttpRequest *r, const uint8_t *bytes, size_t size)
{
    size_t rest = r->length - r->used, count = size < rest ? size : rest;
    memcpy(r->text + r->used, bytes, count);
    r->used += count;
    if (r->used == r->length)
        r->step = HTTP_HAS_BODY;
    return count;
}

size_t http_take(HttpRequest *r, const uint8_t *bytes, size_t size)
{
    size_t i;
    if (r->step == HTTP_NEEDS_BODY)
        return http_body(r, bytes, size);
    for (i = 0; i < size && (r->step == HTTP_EMPTY || r->step == HTTP_NEEDS_HEAD); ++i)
        if (r->path)
            http_header_byte(r, bytes[i]);
        else
            http_line_byte(r, bytes[i]);
    return i;
}

HttpStatus http_route(HttpRequest *r, HttpPath path)
{
    HttpStatus status = r->method == HTTP_UNKNOWN_METHOD ? HTTP_NOT_BUILT
                        : path == HTTP_NO_PATH           ? HTTP_NOT_FOUND
                        : r->method == HTTP_KNOWN_METHOD ? HTTP_NOT_ALLOWED
                        : r->framing == HTTP_CODED       ? HTTP_NOT_BUILT
                        : r->framing == HTTP_CHUNKED     ? HTTP_NO_LENGTH
                        : r->length > JSON_CAP           ? HTTP_LARGE
                        : !r->length                     ? HTTP_BAD
                                                         : HTTP_OK;
    if (status == HTTP_OK)
        r->step = HTTP_NEEDS_BODY;
    else
        http_refuse(r, status);
    return status;
}

static const char *http_reason(HttpStatus status)
{
    switch (status) {
    case HTTP_OK: return "OK";
    case HTTP_BAD: return "Bad Request";
    case HTTP_NOT_FOUND: return "Not Found";
    case HTTP_NOT_ALLOWED: return "Method Not Allowed";
    case HTTP_NO_LENGTH: return "Length Required";
    case HTTP_LARGE: return "Content Too Large";
    case HTTP_LONG_TARGET: return "URI Too Long";
    case HTTP_STOPPED: return "Internal Server Error";
    case HTTP_NOT_BUILT: return "Not Implemented";
    }
    return "";
}

size_t http_response(HttpStatus status, size_t length, char out[HTTP_OUT])
{
    const char *extra = status == HTTP_OK            ? "Content-Type: application/json\r\n"
                        : status == HTTP_NOT_ALLOWED ? "Allow: POST\r\n"
                                                     : "";
    int size = snprintf(out, HTTP_OUT, "HTTP/1.1 %u %s\r\n%sContent-Length: %u\r\nConnection: close\r\n\r\n",
                        (unsigned)status, http_reason(status), extra,
                        status == HTTP_OK ? (unsigned)length : 0u);
    return size > 0 && (size_t)size < HTTP_OUT ? (size_t)size : 0;
}
#endif
