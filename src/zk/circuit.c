/* Lower concrete reductions as they happen, including specialization in
 * the checker. This side trace never changes a semantic value, memo key,
 * arena allocation or fuel charge. Only prove and verify retain the rows. */
#include "circuit.h"
#include "core_domain.h"
#include <stdlib.h>

static Signal literal(int n) {
  return (Signal){0, n};
}

Signal circuit_signal(const Value *v) {
  const CoreDomain *dom = core_config()->domain;
  if (v->kind == DOMAIN_VAL) {
    if (dom && dom->value_signal) return dom->value_signal(v);
    return (Signal){v->as.domain.wire, 0};
  }
  return (Signal){v->as.point.wire, (int)v->as.point.index};
}

void circuit_remember(Value *v, unsigned id) {
  const CoreDomain *dom = core_config()->domain;
  if (v->kind == DOMAIN_VAL) {
    if (dom && dom->value_set_wire) dom->value_set_wire(v, id);
    else v->as.domain.wire = id;
  } else v->as.point.wire = id;
}

unsigned circuit_emit(Circuit *c, GateKind tag, Signal x, Signal y, int z, Rule rule) {
  size_t n = c->rows++;
  if (c->record && !c->oom && n < CIRCUIT_LIMIT) {
    if (n == c->capacity) {
      size_t next = n ? n * 2 : 256;
      Gate *p = realloc(c->gates, next * sizeof(*p));
      if (p) {
        c->gates = p;
        c->capacity = next;
      } else c->oom = 1;
    }
    if (!c->oom) {
      c->gates[n] = (Gate){tag, x, y, z, rule, 0, 0, 0};
      if (x.id) c->gates[x.id-1].uses++;
      if (y.id) c->gates[y.id-1].uses++;
    }
  }
  /* Count mode and over-limit programs still track the presence of wires. */
  return n < CIRCUIT_LIMIT ? (unsigned)n + 1 : CIRCUIT_LIMIT + 1;
}

int circuit_pin(Circuit *c, Signal s) {
  Gate *g;
  if (!s.id || s.id > c->rows || c->oom || !c->record || c->rows > CIRCUIT_LIMIT)
    return 0;
  g = c->gates + s.id - 1;
  if (g->pinned && g->output != s.value) return 0;
  g->pinned = 1;
  g->output = s.value;
  return 1;
}

unsigned circuit_copy(Circuit *c, GateKind tag, Signal x, int z) {
  return circuit_emit(c, tag, x, literal(0), z, (Rule){.u = 1});
}

static void expose(Kernel *k, Value *v) {
  Signal s = circuit_signal(v);
  if (!s.id)
    circuit_remember(v, circuit_copy(k->circuit, v->kind == POINT ? G_RANK : G_COPY, s, s.value));
}

void circuit_binding(Kernel *k, Value *v) {
  const CoreDomain *dom = core_config()->domain;
  if (v->kind == POINT) expose(k, v);
  else if (v->kind == DOMAIN_VAL || v->kind == SUSPENDED) {
    if (dom && dom->circuit_bind) dom->circuit_bind(k, v);
    else if (v->kind == DOMAIN_VAL) expose(k, v);
  }
}

/* Specialization, finite tables and rank encoding are public compiler
 * work. Whenever they consume a computed selector, constrain that branch. */
void circuit_choice(Kernel *k, Value *v) {
  if (k->circuit && (v->kind == POINT || v->kind == DOMAIN_VAL)) {
    Signal s = circuit_signal(v);
    if (s.id) circuit_emit(k->circuit, G_GUARD, s, literal(0), s.value,
                           (Rule){.a = 1, .d = -s.value, .u = 1});
  }
}
