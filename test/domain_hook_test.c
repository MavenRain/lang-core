/* End-to-end test of CoreConfig + CoreDomain extension hooks:
 * defines a tiny custom integer domain (SInt[], Lit[n], Add[a, b]) with
 * cubical Path laws, concrete run observation, ZK circuit gate recording,
 * and real masked FRI prove/verify + mutation refusal. */
#include "core_config.h"
#include "core_domain.h"
#include "finite.h"
#include "proof.h"
#include "run.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { DOM_TYPE = 1, DOM_LIT = 2, DOM_ADD = 3 };

static int sint_marker = 42;

static void need(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "domain_hook_test: failed: %s\n", what);
    exit(1);
  }
}

static int span_eq(const char *src, Span sp, const char *lit) {
  size_t n = sp.end - sp.start.offset;
  return strlen(lit) == n && !memcmp(src + sp.start.offset, lit, n);
}

static int dom_parse_head(const char *src, Span name, int has_bracket, unsigned *tag) {
  if (!has_bracket) return 0;
  if (span_eq(src, name, "SInt")) { *tag = DOM_TYPE; return 1; }
  if (span_eq(src, name, "Lit")) { *tag = DOM_LIT; return 1; }
  if (span_eq(src, name, "Add")) { *tag = DOM_ADD; return 1; }
  return 0;
}

static Expr *dom_parse_expr(void *p, unsigned depth, unsigned tag) {
  Position start = parse_peek(p).at.start;
  Expr *e = parse_domain_node(p, tag, start);
  if (!e) return NULL;
  parse_advance(p); /* head name */
  if (!parse_expect(p, TOK_LS, "expected [", "write domain form with brackets")) return NULL;
  if (tag == DOM_TYPE) {
    if (!parse_expect(p, TOK_RS, "expected ]", "write SInt []")) return NULL;
  } else if (tag == DOM_LIT) {
    Token t = parse_peek(p);
    if (t.kind != TOK_NUMBER) {
      parse_fail(p, "PARSE_EXPECT", "expected integer literal", "write Lit [n]");
      return NULL;
    }
    e->as.domain.literal = t.at;
    parse_advance(p);
    if (!parse_expect(p, TOK_RS, "expected ]", "close Lit [n]")) return NULL;
  } else if (tag == DOM_ADD) {
    e->as.domain.source = parse_term_expr(p, depth + 1);
    if (!e->as.domain.source ||
        !parse_expect(p, TOK_COMMA, "expected ,", "write Add [a, b]")) return NULL;
    e->as.domain.target = parse_term_expr(p, depth + 1);
    if (!e->as.domain.target ||
        !parse_expect(p, TOK_RS, "expected ]", "close Add [a, b]")) return NULL;
  }
  e->at.end = parse_end(p);
  return e;
}

static Quotient *sint_quotient(Kernel *k) {
  Quotient *q = storage(k, sizeof(*q));
  q->domain = &sint_marker;
  q->type = node(k, FINITE);
  q->type->as.finite = q;
  return q;
}

static Value *make_sint(Kernel *k, Quotient *q, int val) {
  int *box = storage(k, sizeof(*box));
  Value *v = node(k, DOMAIN_VAL);
  *box = val;
  v->as.domain.of = q;
  v->as.domain.payload = box;
  return v;
}

static int sint_val(const Value *v) {
  return *(const int *)v->as.domain.payload;
}

static int dom_same_quotient(Kernel *k, Quotient *a, Quotient *b) {
  (void)k;
  return a->domain == &sint_marker && b->domain == &sint_marker;
}

static int dom_same_value(Kernel *k, Value *a, Value *b) {
  (void)k;
  return a->as.domain.of->domain == &sint_marker &&
         b->as.domain.of->domain == &sint_marker &&
         sint_val(a) == sint_val(b);
}

static Value *dom_compute_op(Kernel *k, Operation *op, Value **args) {
  if (op->domain_tag == DOM_ADD &&
      args[0]->kind == DOMAIN_VAL && args[1]->kind == DOMAIN_VAL) {
    return make_sint(k, op->q, sint_val(args[0]) + sint_val(args[1]));
  }
  return NULL;
}

static Term dom_check_expr(Kernel *k, Binding *env, Expr *e, Value *want) {
  (void)want;
  if (e->as.domain.tag == DOM_TYPE) {
    Quotient *q = sint_quotient(k);
    return (Term){universe(k, 0), q->type};
  }
  if (e->as.domain.tag == DOM_LIT) {
    Quotient *q = sint_quotient(k);
    unsigned n = numeral(k, e->as.domain.literal, 10000);
    Value *v = make_sint(k, q, (int)n);
    if (k->circuit)
      circuit_remember(v, circuit_copy(k->circuit, G_COPY, (Signal){0, (int)n}, (int)n));
    return (Term){q->type, v};
  }
  if (e->as.domain.tag == DOM_ADD) {
    Quotient *q = sint_quotient(k);
    Term lhs = evaluate(k, env, e->as.domain.source, q->type);
    Term rhs = evaluate(k, env, e->as.domain.target, q->type);
    Operation *op = storage(k, sizeof(*op));
    Value **args = storage(k, 2 * sizeof(*args));
    op->kind = DOMAIN_EXPR;
    op->domain_tag = DOM_ADD;
    op->q = q;
    op->n = 2;
    args[0] = lhs.value;
    args[1] = rhs.value;
    return (Term){q->type, compute_data(k, op, args)};
  }
  refuse(k, e->at.start, "DOMAIN_BAD", "unknown domain tag", "check domain hooks");
  return (Term){0};
}

static int dom_is_observable(const Value *v) {
  return v->kind == DOMAIN_VAL && v->as.domain.of->domain == &sint_marker;
}

static void dom_format_observation(Sha3 *h, const Value *v) {
  char buf[64];
  snprintf(buf, sizeof(buf), "\"kind\":\"sint\",\"value\":%d", sint_val(v));
  run_fragment(h, buf);
}

static Signal dom_value_signal(const Value *v) {
  return (Signal){v->as.domain.wire, sint_val(v)};
}

static void dom_value_set_wire(Value *v, unsigned id) {
  v->as.domain.wire = id;
}

static void dom_circuit_bind(Kernel *k, Value *v) {
  if (v->kind == DOMAIN_VAL) {
    Signal s = circuit_signal(v);
    if (!s.id) circuit_remember(v, circuit_copy(k->circuit, G_COPY, s, s.value));
  }
}

static void dom_circuit_op(Kernel *k, Operation *op, Value **args, Value *result) {
  if (op->domain_tag == DOM_ADD && result->kind == DOMAIN_VAL) {
    Signal x = circuit_signal(args[0]);
    Signal y = circuit_signal(args[1]);
    int z = sint_val(result);
    /* Constraint: 1*x + 1*y - 1*z = 0 (span 0) and z = 1*x + 1*y */
    Rule r = {0};
    r.a = 1;
    r.b = 1;
    r.c = -1;
    r.u = 1;
    r.v = 1;
    circuit_remember(result, circuit_emit(k->circuit, G_ARITHMETIC, x, y, z, r));
  }
}

static int dom_circuit_pin_value(Circuit *c, const Value *v) {
  if (v->kind != DOMAIN_VAL) return 0;
  return circuit_pin(c, circuit_signal(v));
}

static const CoreDomain sample_domain = {
  dom_parse_head,
  dom_parse_expr,
  dom_check_expr,
  dom_same_quotient,
  dom_same_value,
  dom_compute_op,
  NULL,
  NULL,
  dom_is_observable,
  dom_format_observation,
  dom_value_signal,
  dom_value_set_wire,
  dom_circuit_bind,
  dom_circuit_op,
  dom_circuit_pin_value
};

static const CoreConfig sample_config = {
  "sample-domain",
  "0.1.0",
  0x53444f4du,
  "sample.db",
  "sample-check-v1",
  "sample-store-v1",
  "sample-run-v1",
  "sample-prove-v1",
  "sample-prove-v2",
  "sample-verify-v1",
  "sample-verify-v2",
  "Sample/FRI1",
  "Sample/WHR1",
  "SPF1",
  "SPW1",
  &sample_domain,
  NULL
};

int main(void) {
  static const char src[] =
      "def Int : Type := SInt []\n"
      "def a : Int := Lit [7]\n"
      "def b : Int := Lit [5]\n"
      "def sum : Int := Add [a, b]\n"
      "def total : Int := Add [sum, Lit [30]]\n"
      "def test lawSum : Path Int sum (Lit [12]) := refl\n"
      "def test lawTotal : Path Int total (Lit [42]) := refl\n";
  Program p = {0};
  Kernel k = {0};
  Circuit c = {0};
  const Value *vals[1];
  char *names[1] = {"total"};
  unsigned char trace_digest[32];
  Hash statement = {0}, secret = {0};
  Proof proof = {0};
  size_t i;

  core_set_config(&sample_config);
  c.record = 1;
  k.circuit = &c;
  parse(&p, src, strlen(src));
  need(!p.error.code && p.parsed == 7, "parse domain program");
  check_definitions(&k, &p);
  if (p.error.code)
    fprintf(stderr, "domain_hook_test error: %s at %u:%u: %s (typed=%zu laws=%zu tests=%zu)\n",
            p.error.code, p.error.at.line, p.error.at.col, p.error.message,
            p.typed, p.laws, p.tests);
  need(!p.error.code && p.typed == 7 && p.tests == 2, "check domain program and path laws");
  need(c.rows >= 5 && !c.oom, "domain gates recorded");

  /* Verify concrete observation and circuit pinning */
  need(select_values(&k, &p, 1, names, vals) == 0 && !p.error.code, "select domain observation");
  need(sint_val(vals[0]) == 42, "total evaluates to 42");
  trace_hash(1, names, vals, trace_digest);
  need(dom_circuit_pin_value(&c, vals[0]) == 1, "pin domain output wire");

  /* Real masked FRI prove & verify on the domain-hook circuit */
  memcpy(statement.b, trace_digest, 32);
  for (i = 0; i < 32; i++) secret.b[i] = (unsigned char)(i * 7 + 3);
  need(prove_execution(&c, statement, &secret, &proof) == PROOF_OK, "FRI prove domain circuit");
  need(proof.len > 64 && !memcmp(proof.data, "SPF1", 4), "custom proof magic SPF1");

  /* Clear private witness wires before verification */
  for (i = 0; i < c.rows; i++) {
    if (c.gates[i].x.id) c.gates[i].x.value = 0;
    if (c.gates[i].y.id) c.gates[i].y.value = 0;
    c.gates[i].z = 0;
  }
  need(verify_execution(&c, statement, proof.data, proof.len) == PROOF_OK,
       "FRI verify domain circuit");

  /* Tamper with 1 proof byte -> must refuse */
  proof.data[proof.len - 1] ^= 0x01;
  need(verify_execution(&c, statement, proof.data, proof.len) == PROOF_INVALID,
       "FRI rejects mutated proof");

  free(proof.data);
  free(c.gates);
  free_kernel(&k);
  free_program(&p);
  core_set_config(NULL);
  puts("domain_hook: parse, check, Path laws, run trace, FRI prove/verify + mutation check ok");
  return 0;
}
