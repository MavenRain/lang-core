/* Source reference executor. Checking has already evaluated the program
 * under the kernel's bounds. Reading the trace needs no new reductions. */
#include "run.h"
#include "core_domain.h"
#include "finite.h"
#include "sha3.h"
#include <stdio.h>
#include <string.h>

static const Binding *lookup_output(const Kernel *k, const Program *p, const char *name) {
  size_t i, length = strlen(name);
  for (i = 0; i < k->slots; i++) {
    const Binding *b;
    for (b = k->globals[i]; b; b = b->next) {
      size_t start = b->name.start.offset;
      if (b->name.end - start == length && !memcmp(p->source + start, name, length))
        return b;
    }
  }
  return NULL;
}

static int observable(const Value *v) {
  const CoreDomain *dom = core_config()->domain;
  if (v->kind == POINT) return 1;
  if (dom && dom->is_observable) return dom->is_observable(v);
  return 0;
}

/* The public claim hashes the exact run line, including names and LF.
 * Emit arbitrarily long source names directly. All formatted fragments
 * below contain only bounded integers and constant strings. */
void run_fragment(Sha3 *h, const char *s) {
  if (h) sha3_absorb(h, s, strlen(s));
  else fputs(s, stdout);
}

static void observation(Sha3 *h, const Value *v) {
  const CoreDomain *dom = core_config()->domain;
  char text[128];
  if (v->kind == POINT) {
    const Quotient *q = v->as.point.of;
    snprintf(text, sizeof(text), "\"kind\":\"%s\",\"size\":%u,\"rank\":%u",
             q->domain ? "domain" : "class", q->size, v->as.point.index);
    run_fragment(h, text);
    return;
  }
  if (dom && dom->format_observation) dom->format_observation(h, v);
}

int select_values(const Kernel *k, Program *p, int count, char **names, const Value **values) {
  int i;
  if (count < 1 || count > TRACE_LIMIT) {
    p->error.code = "RUN_COUNT";
    p->error.message = "invalid observation count";
    p->error.hint = "request 1 to 64 names";
    return 0;
  }
  for (i = 0; i < count; i++) {
    const Binding *b = lookup_output(k, p, names[i]);
    if (!b) {
      p->error.code = "RUN_NAME";
      p->error.message = "observation name is not defined";
      p->error.hint = "use a top-level definition from the checked program";
      return i + 1;
    }
    values[i] = b->term.value;
    if (!observable(values[i])) {
      p->error = (Diagnostic){"RUN_OUTPUT", b->name, b->name.start,
          "observation is not concrete data",
          "select a concrete finite class or observable domain value"};
      return i + 1;
    }
  }
  return 0;
}

static void encode_trace(Sha3 *h, int count, char **names, const Value *const *values) {
  int i;
  run_fragment(h, "{\"schema\":\"");
  run_fragment(h, core_config()->run_schema);
  run_fragment(h, "\",\"ok\":true,\"trace\":[");
  for (i = 0; i < count; i++) {
    /* Only verified source identifiers reach this point. */
    if (i) run_fragment(h, ",");
    run_fragment(h, "{\"name\":\"");
    run_fragment(h, names[i]);
    run_fragment(h, "\",");
    observation(h, values[i]);
    run_fragment(h, "}");
  }
  run_fragment(h, "],\"diagnostics\":[]}\n");
}

void print_trace(int count, char **names, const Value *const *values) {
  encode_trace(NULL,count,names,values);
}

void trace_hash(int count, char **names, const Value *const *values, unsigned char out[32]) {
  Sha3 h = {0};
  encode_trace(&h,count,names,values);
  sha3_finish(&h,out);
}

int write_trace(const Kernel *k, Program *p, int count, char **names) {
  const Value *values[TRACE_LIMIT];
  int at = select_values(k, p, count, names, values);
  if (!p->error.code) print_trace(count, names, values);
  return at;
}
