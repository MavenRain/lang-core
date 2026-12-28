/* Check the tree independently of the formatter and its golden files. */
#include "front.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(int ok, const char *label) {
  if (!ok) {
    fprintf(stderr, "AST: %s\n", label);
    exit(1);
  }
}

static char source[8192];

static int spells(Span s, const char *want) {
  return s.end == s.start.offset + strlen(want) && s.end <= sizeof(source) &&
         memcmp(source + s.start.offset, want, strlen(want)) == 0;
}

static void load(Program *p, const char *file) {
  size_t n;
  FILE *in = fopen(file, "rb");
  check(in != NULL, "read fixture");
  n = fread(source, 1, sizeof(source), in);
  check(n < sizeof(source) && !ferror(in), "complete fixture");
  fclose(in);
  parse(p, source, n);
}

static void binders(void) {
  Program p;
  Expr *e;
  Wall *w;
  load(&p, "test/fixtures/binders.core");
  check(!p.error.code && p.parsed == 1 && p.first, "dependent program");
  e = p.first->type;
  check(e->kind == PI && spells(e->as.lambda.name, "X"), "outer Pi");
  e = e->as.lambda.body;
  check(e->kind == PI && e->as.lambda.type->kind == ARROW &&
        e->as.lambda.body->kind == PI, "dependent binder scope");
  e = e->as.lambda.body->as.lambda.body;
  check(e->kind == PATHP && e->as.path.type->kind == GROUP &&
        e->as.path.type->as.group->kind == LAMBDA, "path family");
  e = p.first->value;
  while (e->kind == LAMBDA) e = e->as.lambda.body;
  check(e->kind == HCOMP && spells(e->as.comp.base->at, "(u j)"), "composition cap");
  w = e->as.comp.walls;
  check(w && !w->next && w->tube->kind == LAMBDA && w->face && !w->face->next &&
        spells(w->face->dim->at, "(i)") && spells(w->face->end->at, "i1"), "face and tube");
  free_program(&p);
}

static void finite_syntax(void) {
  Program p;
  Definition *d;
  Expr *e;
  Field *field;
  Relation *rel;
  Clause *c;
  load(&p, "test/fixtures/layout.core");
  d = p.first;
  check(!p.error.code && p.parsed == 9 && d && d->monoid && spells(d->name, "Join"),
        "monoid declaration");
  check(d->rows && d->rows->next && !d->rows->next->next &&
        d->rows->entries->next && spells(d->rows->entries->next->at, "1"), "table rows");
  d = d->next;
  e = d->value;
  check(e->kind == QUOT && spells(e->as.quot.observer->at, "(Join)"), "named observer");
  field = e->as.quot.fields->next;
  rel = e->as.quot.relations;
  check(field && spells(field->at, "raise arity 1=>1") && spells(field->arity, "1") &&
        field->images && spells(field->images->at, "1"), "generator arity and image");
  check(rel && rel->left->next && !rel->left->next->next &&
        spells(rel->left->next->label, "raise") && spells(rel->right->label, "raise"),
        "history equation");
  d = d->next;
  check(d->value->kind == MAKE && spells(d->value->as.data.label, "low"), "constructor");
  d = d->next->next;
  e = d->value->as.quot.observer;
  check(e->kind == APPLY && e->as.binary.right->kind == NUMBER, "depth");
  d = d->next;
  check(d->value->kind == PACK && d->value->as.data.cases->body->kind == GROUP, "record");
  d = d->next;
  check(d->value->kind == OBSERVE && !d->value->as.data.cases->body, "test path");
  d = d->next;
  c = d->value->as.data.cases;
  check(d->value->kind == FOLD && c && c->next && !c->next->next &&
        spells(c->next->label, "raise") && spells(c->next->body->at, "raise"), "fold clauses");
  free_program(&p);
  load(&p, "test/fixtures/query-tree.core");
  check(!p.error.code && p.parsed == 16, "query tree");
  for (d = p.first; d && !spells(d->name, "view"); d = d->next) {}
  check(d && d->value->kind == UNFOLD && d->value->as.data.steps &&
        spells(d->value->as.data.steps->body->at, "transition"), "continuation");
  e = d->next->value;
  check(e->kind == OBSERVE && e->as.data.cases->next &&
        !e->as.data.cases->next->next, "two tests");
  free_program(&p);
}

static Expr *body(Program *p, const char *name) {
  Definition *d;
  Expr *e;
  for (d = p->first; d && !spells(d->name, name); d = d->next) {}
  check(!p->error.code && d && d->value, name);
  e = d->value;
  while (e->kind == LAMBDA) e = e->as.lambda.body;
  return e;
}

static void cubical_syntax(void) {
  Program p;
  Expr *e;
  Wall *w;
  load(&p, "test/fixtures/twisted.core");
  e = body(&p, "identity");
  check(e->kind == CUBICAL && e->as.cube.form == TW_PAIR &&
        spells(e->as.cube.first->at, "M") && !e->as.cube.second &&
        spells(e->as.cube.args[0]->at, "(fun (i : I) => left [i])") &&
        spells(e->as.cube.args[1]->at, "(fun (i : I) => right [i])") &&
        !e->as.cube.args[2], "common midpoint and legs");
  e = body(&p, "flipped");
  check(e->kind == CUBICAL && e->as.cube.form == TW_SWAP &&
        spells(e->as.cube.first->at, "asymmetric"), "swap operand");
  free_program(&p);
  load(&p, "test/fixtures/univalence.core");
  e = body(&p, "line");
  check(e->kind == CUBICAL && e->as.cube.form == GL_INTRO &&
        spells(e->as.cube.first->at, "B") && spells(e->as.cube.args[0]->at, "((forward [e]) x)"),
        "glue base");
  w = e->as.cube.walls;
  check(w && w->next && !w->next->next && spells(w->face->dim->at, "i") &&
        spells(w->face->end->at, "i0") && spells(w->tube->at, "e") &&
        spells(w->part->at, "x") && w->next->tube->kind == CUBICAL &&
        w->next->tube->as.cube.form == EQ_ID && w->next->part->kind == APPLY,
        "both equivalences and local elements in source order");
  free_program(&p);
  load(&p, "test/fixtures/local.core");
  e = body(&p, "local");
  check(e->kind == CUBICAL && e->as.cube.form == TRUNCATION &&
        spells(e->as.cube.first->at, "P") && spells(e->as.cube.second->at, "h") &&
        !e->as.cube.args[0], "local proposition certificate");
  e = body(&p, "example");
  check(e->kind == CUBICAL && e->as.cube.form == SQUASH &&
        spells(e->as.cube.second->at, "only") && spells(e->as.cube.args[0]->at, "fact") &&
        spells(e->as.cube.args[1]->at, "u"), "proof comparison operands");
  free_program(&p);
}

int main(void) {
  Program p;
  Definition *d;
  Field *f;
  Expr *e;
  size_t n;
  load(&p, "test/fixtures/syntax.core");
  check(!p.error.code && p.parsed == 9, "complete program");
  n = 0;
  for (d = p.first; d; d = d->next) {
    check(d->type && d->value && n < p.parsed, "complete definition");
    n++;
  }
  check(n == p.parsed, "definition list length");
  d = p.first;
  check(d && d->at.start.line == 2 && d->at.start.col == 1 &&
        spells(d->name, "Parity") && spells(d->at, "def  Parity:Type:=quot(cell{even,odd})by Toggle"),
        "definition and name spans");
  e = d->value;
  check(e->kind == QUOT && !e->as.quot.dual && e->as.quot.observer &&
        spells(e->as.quot.observer->at, "Toggle"),
        "cell and observer");
  d = d->next;
  e = d->value;
  check(e->kind == QUOT && e->as.quot.observer && e->as.quot.observer->kind == APPLY &&
        spells(e->as.quot.observer->at, "Sat N"), "observer application");
  d = d->next;
  e = d->value;
  check(e->kind == QUOT && e->as.quot.dual, "cocell");
  f = e->as.quot.fields;
  check(f && f->next && f->next->next && !f->next->next->next, "three cocell fields");
  f = f->next->next;
  check(f->type && spells(f->at, "at: Index -> Parity") && f->type->kind == ARROW,
        "typed field span");
  d = d->next->next;
  e = d->type;
  check(e->kind == ARROW && e->as.binary.left && e->as.binary.right &&
        e->as.binary.left->kind == GROUP && e->as.binary.right->kind == ARROW,
        "right associative arrow");
  e = d->value;
  check(e->kind == LAMBDA && spells(e->as.lambda.name, "read"), "outer binder");
  e = e->as.lambda.body;
  check(e && e->kind == LAMBDA && e->as.lambda.body &&
        e->as.lambda.body->kind == APPLY && spells(e->as.lambda.body->at, "read x"), "lambda scope");
  d = d->next->next;
  e = d->type;
  check(e->kind == PATH && e->as.path.type && e->as.path.from && e->as.path.to &&
        spells(e->as.path.type->at, "(Path A x x)") &&
        e->as.path.from->kind == REFL && e->as.path.to->kind == REFL && d->value->kind == REFL,
        "path endpoints");
  free_program(&p);
  binders();
  finite_syntax();
  cubical_syntax();
  puts("ast: syntax, binders, finite quotients, and cubical forms ok");
  return 0;
}
