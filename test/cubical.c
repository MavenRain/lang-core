/* Exercise the checked examples independently of the CLI and the laws.
 * Use the source and target strides to calculate every expected index. */
#include "circuit.h"
#include "cubical.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static Program program;
static Kernel kernel;
static char source[16384];

static void check(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "cubical: %s\n", what);
    exit(1);
  }
}

static Term get(const char *name) {
  Definition *d;
  for (d = program.first; d; d = d->next) {
    size_t start = d->name.start.offset;
    if (d->name.end - start == strlen(name) && !memcmp(source + start, name, strlen(name)))
      return resolve(&kernel, NULL, d->name);
  }
  check(0, name);
  return (Term){0};
}

static void points(Kernel *k) {
  Value *p[] = {&low, &apex, &high};
  const char *names[] = {"L", "M", "R"};
  Term id = get("identity"), rev = get("reverse"), path = get("asymmetric");
  unsigned i;
  for (i = 0; i < 3; i++) {
    Value *u = get(names[i]).value;
    Value *v = swap_tw(k, NULL, u);
    check(u == p[i] && v == p[2-i], "closed Tw point and swap");
    check(apply(k, id.value, u, id.type) == u, "two-leg identity");
    check(apply(k, rev.value, u, rev.type) == v, "twisted reversal");
    check(apply(k, path.value, u, path.type) == (i ? &one : &zero), "asymmetric path");
    check(apply(k, swap_tw(k, path.type, path.value), u, NULL) == (i < 2 ? &one : &zero),
          "swapped asymmetric path");
  }
  check(k->circuit->rows == 1, "only the finite tag needs a row");
}

static void fixture(const char *path, void (*test)(Kernel *)) {
  Circuit c = {0};
  FILE *in = fopen(path, "rb");
  size_t n;
  check(in != NULL, path);
  n = fread(source, 1, sizeof(source), in);
  check(n < sizeof(source) && !ferror(in) && !fclose(in), "fixture read");
  kernel = (Kernel){0};
  c.record = 1;
  kernel.circuit = &c;
  parse(&program, source, n);
  check_definitions(&kernel, &program);
  check(!program.error.code && program.typed == program.parsed, path);
  if (setjmp(kernel.stop)) check(0, program.error.code);
  kernel.fuel = 200000;
  test(&kernel);
  check(!kernel.depth, "balanced kernel depth");
  free(c.gates);
  free_kernel(&kernel);
  free_program(&program);
}

static void soundness_invariants(Kernel *k) {
  Value *bit = get("Bit").value;
  Value *start = get("start").value;
  Value *swap = get("swap").value;
  Value *x_glue = get("xGlue").value;
  Value *ua_start = ua(k, start->as.equiv->type, start);
  Value *i = fresh(k), *j = fresh(k), *m = fresh(k);
  Value *data = apply(k, ua_start, i, NULL);
  Value *wall_tube = line(k, i, apply(k, x_glue, i, NULL));
  System *walls = wall(k, equation(k, j, &zero, NULL), wall_tube, NULL);
  Value *moved = kan_glue(k, data, i, walls, bit, TO_ZERO);
  Assignment on_wall = {j, &zero, NULL, 0};
  Value *at_wall = substitute(k, moved, &on_wall);
  Value *want_wall = apply(k, x_glue, &zero, NULL);
  Value *im = lattice(k, JOIN, i, m);
  Value *data_p = apply(k, ua_start, im, NULL);
  Value *wall_p_tube = line(k, i, apply(k, x_glue, im, NULL));
  System *walls_p = wall(k, equation(k, j, &zero, NULL), wall_p_tube, NULL);
  Value *moved_p = kan_glue(k, data_p, i, walls_p, bit, TO_ZERO);
  Value *at_wall_p = substitute(k, moved_p, &on_wall);
  Value *end_p = apply(k, ua_start, m, NULL);
  Value *id_eq = identity_equiv(k, bit, universe(k, 0));
  Assignment noop = {fresh(k), &zero, NULL, 0};
  Value *sub_eq;
  EquivField f;
  /* Bug 1a: moving kan_glue with total target chart must hold the wall endpoint. */
  check(convert(k, at_wall, want_wall), "kan_glue moving walls must match target wall endpoint");
  /* Bug 1b: moving kan_glue with partial target charts must hold wall base via still proof. */
  check(convert(k, unglue(k, end_p, at_wall_p), bit),
        "kan_glue partial target must hold wall ambient base");
  /* Bug 2: every constructed or substituted EQUIVALENCE must satisfy v->stamp >= field->stamp. */
  for (f = FORWARD; f < EQ_FIELDS; f++) {
    check(swap->stamp >= swap->as.equiv->field[f]->stamp, "equivalence stamp must cover all fields");
    check(id_eq->stamp >= id_eq->as.equiv->field[f]->stamp, "identity_equiv stamp must cover all fields");
  }
  noop.key = i;
  sub_eq = substitute(k, swap, &noop);
  for (f = FORWARD; f < EQ_FIELDS; f++)
    check(sub_eq->stamp >= sub_eq->as.equiv->field[f]->stamp, "substituted equivalence stamp must cover all fields");
}

int main(void) {
  fixture("test/fixtures/twisted.core", points);
  fixture("test/fixtures/soundness.core", soundness_invariants);
  puts("cubical: Tw[2] three points, swap, asymmetric paths, kan_glue walls, stamp invariant ok");
  return 0;
}
