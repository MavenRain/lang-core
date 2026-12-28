#ifndef LANGCORE_HTTP_H
#define LANGCORE_HTTP_H

#include <stddef.h>
#include <stdint.h>

#define HTTP_BODY_CAP 8192u
#ifndef JSON_CAP
#define JSON_CAP HTTP_BODY_CAP
#endif

/* Bytes to a request. This code has no socket, no clock and no work unit, and
   it allocates nothing. The caller owns each HttpRequest. */

#define HTTP_LINE 256u   /* The request line with no CRLF. */
#define HTTP_HEAD 8192u  /* All header lines, each with its CRLF. */
#define HTTP_OUT 128u    /* `100 Continue` and the longest head of a response. */

typedef enum {
    HTTP_EMPTY,       /* No byte of the request line. */
    HTTP_NEEDS_HEAD,
    HTTP_HAS_HEAD,    /* The caller calls http_route. */
    HTTP_NEEDS_BODY,
    HTTP_HAS_BODY,
    HTTP_REFUSED
} HttpStep;

typedef enum { HTTP_POST, HTTP_KNOWN_METHOD, HTTP_UNKNOWN_METHOD } HttpMethod;
typedef enum { HTTP_1_0, HTTP_1_1 } HttpVersion;  /* HTTP_1_1: also 1.2 to 1.9. */
typedef enum { HTTP_NO_HOST, HTTP_HOST } HttpHost;
typedef enum {
    HTTP_NO_BODY, HTTP_LENGTH, HTTP_CHUNKED,
    HTTP_CODED        /* A coding, then chunked. */
} HttpFraming;
typedef enum { HTTP_NO_EXPECT, HTTP_CONTINUE } HttpExpect;
typedef enum { HTTP_NO_PATH, HTTP_PATH } HttpPath;

typedef enum {
    HTTP_OK = 200, HTTP_BAD = 400, HTTP_NOT_FOUND = 404, HTTP_NOT_ALLOWED = 405,
    HTTP_NO_LENGTH = 411, HTTP_LARGE = 413, HTTP_LONG_TARGET = 414,
    HTTP_STOPPED = 500, HTTP_NOT_BUILT = 501
} HttpStatus;

typedef struct {
    HttpStep step;
    HttpStatus status;       /* Only in HTTP_REFUSED. */
    HttpMethod method;
    HttpVersion version;
    HttpHost host;
    HttpFraming framing;
    HttpExpect expect;
    size_t length;           /* Of the body. It stops at JSON_CAP + 1. */
    size_t line_used, head;  /* Bytes of the request line and of the header lines. */
    size_t used;             /* Bytes in `text`. */
    size_t path, path_size;  /* A place in `line`. `path` is 0 only before the end of the line. */
    char line[HTTP_LINE];
    char text[JSON_CAP];     /* A header line, then the body, then the answer. */
} HttpRequest;

void http_begin(HttpRequest *r);
/* Gives the count of bytes that it used. It stops after the head, after the
   body and after the byte that shows a fault. The pieces of the input do not
   change the result. */
size_t http_take(HttpRequest *r, const uint8_t *bytes, size_t size);
/* Only in HTTP_HAS_HEAD. `path` tells if an endpoint has the path. Gives
   HTTP_OK and HTTP_NEEDS_BODY, or the status and HTTP_REFUSED. */
HttpStatus http_route(HttpRequest *r, HttpPath path);
/* Writes the complete head of a response and gives its size. An error has no
   body, so `length` counts only for HTTP_OK. */
size_t http_response(HttpStatus status, size_t length, char out[HTTP_OUT]);

#endif
