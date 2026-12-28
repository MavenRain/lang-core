#ifndef LANGCORE_DOMAIN_H
#define LANGCORE_DOMAIN_H

#include "circuit.h"
#include "sha3.h"

/* Optional domain extension hooks for languages that add custom primitive
 * types, operations, or proof gates on top of the cubical + F1 kernel.
 * Any NULL pointer uses pure-core behavior. */
struct CoreDomain {
  /* Syntax hook: return 1 and set *tag if `name` starts a bracketed domain
   * expression (such as `Fx[16,8]`). `parse_expr` consumes it into a
   * DOMAIN_EXPR node using parser helpers in front.h. */
  int (*parse_head)(const char *source, Span name, int has_bracket, unsigned *tag);
  Expr *(*parse_expr)(void *parser, unsigned depth, unsigned tag);

  /* Checker hook for DOMAIN_EXPR nodes. */
  Term (*check_expr)(Kernel *k, Binding *env, Expr *e, Value *want);

  /* Quotient & value conversion hooks for domain-backed carriers. */
  int (*same_quotient)(Kernel *k, Quotient *a, Quotient *b);
  int (*same_value)(Kernel *k, Value *a, Value *b);

  /* Operational semantics & memoization hooks for DOMAIN_EXPR operations. */
  Value *(*compute_op)(Kernel *k, Operation *op, Value **args);
  int (*memo_specialize)(const Operation *op);
  int (*finite_cases)(Kernel *k, Value *a, Value *b, int *handled);

  /* Reference executor & trace JSON hooks for concrete domain values. */
  int (*is_observable)(const Value *v);
  void (*format_observation)(Sha3 *h, const Value *v);

  /* ZK circuit recording hooks for domain values and operations. */
  Signal (*value_signal)(const Value *v);
  void (*value_set_wire)(Value *v, unsigned id);
  void (*circuit_bind)(Kernel *k, Value *v);
  void (*circuit_op)(Kernel *k, Operation *op, Value **args, Value *result);
  int (*circuit_pin_value)(Circuit *c, const Value *v);
};

/* Helper for format_observation callbacks: absorbs into h when non-NULL,
 * otherwise writes to stdout. */
void run_fragment(Sha3 *h, const char *s);

#endif
