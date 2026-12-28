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

int main(void) {
  fixture("test/fixtures/twisted.core", points);
  puts("cubical: Tw[2] three points, swap, asymmetric paths ok");
  return 0;
}
