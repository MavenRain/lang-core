#include "cli.h"
#include "core_config.h"
#include "mcp.h"
#include "run.h"
#include "store.h"
#include "whir.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum { ACCEPT = 0, REFUSE = 1, FAULT = 2 } Verdict;
typedef enum { CHECK, JSON, FMT, FMT_CHECK, RUN, PROVE, VERIFY } Mode;

typedef struct {
  const char *prelude[2];
  unsigned libraries;
  ProofFormat format;
  const char *output, *claim;
  int count;
  char **names;
} Inputs;

static void issue(Diagnostic *e, const char *code, const char *message, const char *hint) {
  e->code = code;
  e->message = message;
  e->hint = hint;
}

static char *read_file_bytes(const char *path, size_t *length, Diagnostic *e) {
  FILE *f = fopen(path, "rb");
  char *buf;
  size_t n;
  int failed;
  if (!f) {
    issue(e, "IO", "cannot open source file", "check the file path and permissions");
    return NULL;
  }
  buf = malloc(SOURCE_CAP + 2);
  if (!buf) {
    fclose(f);
    issue(e, "OOM", "cannot allocate source buffer", "free memory and retry");
    return NULL;
  }
  n = fread(buf, 1, SOURCE_CAP + 1, f);
  failed = ferror(f);
  if (fclose(f) || failed) {
    free(buf);
    issue(e, "IO", "cannot read source file", "check the file path and permissions");
    return NULL;
  }
  if (n > SOURCE_CAP) {
    free(buf);
    issue(e, "IO_SIZE", "source exceeds 1 MiB", "split the source into smaller files");
    return NULL;
  }
  buf[n] = 0;
  *length = n;
  return buf;
}

char *load_source(const char *path, Program *p) {
  size_t n = 0;
  char *source = read_file_bytes(path, &n, &p->error);
  if (!source) return NULL;
  parse(p, source, n);
  return source;
}

static char *load_program(const Inputs *in, const char *file, Program *p) {
  char *buf;
  size_t used = 0, i;
  if (!in->libraries) return load_source(file, p);
  buf = malloc(SOURCE_CAP + 2);
  if (!buf) {
    issue(&p->error, "OOM", "cannot allocate combined source buffer", "free memory and retry");
    return NULL;
  }
  for (i = 0; i <= in->libraries; i++) {
    const char *path = i < in->libraries ? in->prelude[i] : file;
    size_t n = 0;
    char *part = read_file_bytes(path, &n, &p->error);
    if (!part) { free(buf); return NULL; }
    if (i == in->libraries) p->input_start = used;
    if (n > SOURCE_CAP - used || (n && part[n - 1] != '\n' && used + n + 1 > SOURCE_CAP)) {
      free(part);
      free(buf);
      issue(&p->error, "IO_SIZE", "combined source exceeds 1 MiB", "use smaller preludes or input");
      return NULL;
    }
    memcpy(buf + used, part, n);
    used += n;
    if (n && part[n - 1] != '\n') buf[used++] = '\n';
    free(part);
  }
  buf[used] = 0;
  parse(p, buf, used);
  return buf;
}

static Position pos_after_prefix(const char *s, size_t n) {
  Position at = {0, 1, 1};
  size_t i;
  for (i = 0; i < n; i++) {
    if (s[i] == '\n') { at.line++; at.col = 1; }
    else at.col++;
  }
  at.offset = n;
  return at;
}

static void json_str(const char *s, size_t n) {
  size_t i;
  putchar('"');
  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '"' || c == '\\') { putchar('\\'); putchar((char)c); }
    else if (c < ' ' || c > '~') printf("\\u%04x", (unsigned)c);
    else putchar((char)c);
  }
  putchar('"');
}

static const char *mode_schema(Mode mode, ProofFormat format) {
  const CoreConfig *cfg = core_config();
  switch (mode) {
    case RUN: return cfg->run_schema;
    case PROVE: return format == RECURSIVE_WHIR ? cfg->prove_schema_whir : cfg->prove_schema_fri;
    case VERIFY: return format == RECURSIVE_WHIR ? cfg->verify_schema_whir : cfg->verify_schema_fri;
    default: return cfg->check_schema;
  }
}

static void json(const Program *p, Mode mode, int observation, ProofFormat format) {
  const Diagnostic *e = &p->error;
  printf("{\"schema\":\"%s\",\"ok\":%s", mode_schema(mode, format), e->code ? "false" : "true");
  if (mode == JSON) {
    printf(",\"counts\":{\"parsed\":%zu,\"typed\":%zu,\"laws\":%zu,\"tests\":%zu,\"circuit_rows\":%zu}",
           p->parsed, p->typed, p->laws, p->tests, p->circuit_rows);
  }
  fputs(",\"diagnostics\":[", stdout);
  if (e->code) {
    printf("{\"code\":\"%s\",\"def\":", e->code);
    if (e->name.end > e->name.start.offset && p->source)
      json_str(p->source + e->name.start.offset, e->name.end - e->name.start.offset);
    else fputs("null", stdout);
    if (observation > 0) printf(",\"observation\":%d", observation);
    printf(",\"line\":%u,\"col\":%u,\"message\":", e->at.line, e->at.col);
    json_str(e->message, strlen(e->message));
    fputs(",\"hint\":", stdout);
    json_str(e->hint, strlen(e->hint));
    putchar('}');
  }
  puts("]}");
}

static Verdict print_source(Program *p, Mode mode) {
  size_t length = 0, same = 0;
  char *text = format(p, &length);
  Verdict v = ACCEPT;
  if (!text) return FAULT;
  if (mode == FMT) {
    if (fwrite(text, 1, length, stdout) != length) v = FAULT;
  } else {
    while (same < length && same < p->length && text[same] == p->source[same]) same++;
    if (same != length || same != p->length) {
      issue(&p->error, "FMT_DIFF", "source differs from canonical text", "run langc fmt FILE");
      p->error.at = pos_after_prefix(p->source, same);
      v = REFUSE;
    }
  }
  free(text);
  return v;
}

static Verdict finish(Verdict result) {
  if (fflush(stdout) || ferror(stdout)) {
    fputs("langc: IO 0:0: cannot write stdout (hint: check the output stream)\n", stderr);
    return FAULT;
  }
  return result;
}

static Verdict process(const char *file, Mode mode, Inputs in) {
  Program p = {0};
  char *source = load_program(&in, file, &p);
  Diagnostic *e = &p.error;
  int observation = 0;
  Verdict v = ACCEPT;
  if (!source) v = FAULT;
  else if (e->code) v = strcmp(e->code, "OOM") == 0 ? FAULT : REFUSE;
  else if (mode == FMT || mode == FMT_CHECK) v = print_source(&p, mode);
  else {
    Kernel k = {0};
    Circuit circuit = {0};
    circuit.record = mode == PROVE || mode == VERIFY;
    if (mode == JSON || circuit.record) k.circuit = &circuit;
    check_definitions(&k, &p);
    if (!e->code) p.circuit_rows = circuit.rows;
    if (!e->code && mode == RUN) observation = write_trace(&k, &p, in.count, in.names);
    if (!e->code && circuit.record)
      v = (Verdict)proof_command(&k, &p, in.format, mode == VERIFY, in.output, in.claim,
                                 in.count, in.names, &observation);
    else if (e->code) v = !strcmp(e->code, "OOM") ? FAULT : REFUSE;
    free(circuit.gates);
    free_kernel(&k);
  }
  if (mode == JSON || ((mode == RUN || mode == PROVE || mode == VERIFY) && e->code))
    json(&p, mode, observation, in.format);
  if (mode == CHECK && v == ACCEPT) puts("ok");
  if (e->code) {
    fprintf(stderr, "langc: %s %u:%u: %s (hint: %s)\n", e->code, e->at.line, e->at.col,
            e->message, e->hint);
  }
  free_program(&p);
  free(source);
  return finish(v);
}

static void resolve_rel(const char *dir, size_t dir_len, const char *rel, char *out, size_t cap) {
  if (rel[0] == '/' || !dir_len) {
    snprintf(out, cap, "%s", rel);
  } else {
    snprintf(out, cap, "%.*s/%s", (int)dir_len, dir, rel);
  }
}

/* Single-process batch fixture runner for fast regression suites.
 * Manifest format: EXPECT PATH [PRELUDE1 [PRELUDE2]]
 * where EXPECT is ok, refuse, refuse:CODE, or fmt. */
static Verdict run_manifest(const char *manifest_path) {
  FILE *f = fopen(manifest_path, "rb");
  const char *slash = strrchr(manifest_path, '/');
  size_t dir_len = slash ? (size_t)(slash - manifest_path) : 0;
  char line[4096];
  unsigned lineno = 0;
  size_t passed = 0, failed = 0, total = 0;
  int first_fail = 1;
  if (!f) {
    fprintf(stderr, "langc: IO 0:0: cannot open manifest %s\n", manifest_path);
    return FAULT;
  }
  printf("{\"schema\":\"%s\",\"failures\":[", core_config()->check_schema);
  while (fgets(line, sizeof(line), f)) {
    char *toks[4], *p = line;
    int ntok = 0;
    char paths[3][4096];
    Inputs in = {0};
    Program prog = {0};
    char *source;
    const char *got = "ok";
    int match = 0;
    lineno++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (!*p || *p == '#') continue;
    while (*p && ntok < 4) {
      toks[ntok++] = p;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
      if (*p) *p++ = 0;
      while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    }
    if (ntok < 2) continue;
    total++;
    resolve_rel(manifest_path, dir_len, toks[1], paths[0], sizeof(paths[0]));
    if (ntok >= 3) {
      resolve_rel(manifest_path, dir_len, toks[2], paths[1], sizeof(paths[1]));
      in.prelude[in.libraries++] = paths[1];
    }
    if (ntok >= 4) {
      resolve_rel(manifest_path, dir_len, toks[3], paths[2], sizeof(paths[2]));
      in.prelude[in.libraries++] = paths[2];
    }
    source = load_program(&in, paths[0], &prog);
    if (!source) {
      got = prog.error.code ? prog.error.code : "IO";
    } else if (prog.error.code) {
      got = prog.error.code;
    } else if (!strcmp(toks[0], "fmt")) {
      size_t flen = 0;
      char *ftext = format(&prog, &flen);
      if (!ftext) got = "OOM";
      else {
        if (flen != prog.length || memcmp(ftext, prog.source, flen)) got = "FMT_DIFF";
        free(ftext);
      }
    } else {
      Kernel k = {0};
      check_definitions(&k, &prog);
      if (prog.error.code) got = prog.error.code;
      free_kernel(&k);
    }
    if (!strcmp(toks[0], "ok") || !strcmp(toks[0], "fmt")) match = !strcmp(got, "ok");
    else if (!strcmp(toks[0], "refuse"))
      match = strcmp(got, "ok") != 0 && strcmp(got, "IO") != 0 && strcmp(got, "OOM") != 0;
    else if (!strncmp(toks[0], "refuse:", 7)) match = !strcmp(got, toks[0] + 7);
    if (match) passed++;
    else {
      failed++;
      if (!first_fail) putchar(',');
      first_fail = 0;
      printf("{\"line\":%u,\"path\":", lineno);
      json_str(toks[1], strlen(toks[1]));
      fputs(",\"expect\":", stdout);
      json_str(toks[0], strlen(toks[0]));
      fputs(",\"got\":", stdout);
      json_str(got, strlen(got));
      putchar('}');
    }
    free_program(&prog);
    free(source);
  }
  fclose(f);
  printf("],\"ok\":%s,\"passed\":%zu,\"failed\":%zu,\"total\":%zu}\n",
         failed ? "false" : "true", passed, failed, total);
  return finish(failed ? REFUSE : ACCEPT);
}

int core_cli_main(const CoreConfig *cfg, int argc, char **argv) {
  core_set_config(cfg);
  if (argc == 2 && !strcmp(argv[1], "mcp")) return mcp_serve(NULL);
  if (argc == 4 && !strcmp(argv[1], "--db") && !strcmp(argv[3], "mcp"))
    return mcp_serve(argv[2]);
  return core_cli(argc, argv);
}

int core_cli(int argc, char **argv) {
  const CoreConfig *cfg = core_config();
  Inputs in = {0};
  if (argc == 2 && strcmp(argv[1], "--version") == 0) {
    printf("%s langc %s\n", cfg->name, cfg->version);
    return finish(ACCEPT);
  }
  while (argc > 2 && !strcmp(argv[1], "--prelude") && in.libraries < 2 &&
         strncmp(argv[2], "--", 2)) {
    in.prelude[in.libraries++] = argv[2];
    argv += 2;
    argc -= 2;
  }
  if (!in.libraries && argc == 4 && !strcmp(argv[1], "check") && !strcmp(argv[2], "--manifest"))
    return run_manifest(argv[3]);
  if (argc == 3 && strcmp(argv[1], "check") == 0 && strcmp(argv[2], "--json") != 0)
    return process(argv[2], CHECK, in);
  if (argc == 4 && strcmp(argv[1], "check") == 0 && strcmp(argv[2], "--json") == 0)
    return process(argv[3], JSON, in);
  if (argc >= 4 && (!strcmp(argv[1], "prove") || !strcmp(argv[1], "verify"))) {
    int start = 2, checking = !strcmp(argv[1], "verify");
    if (!strcmp(argv[start], "--whir")) {
      in.format = RECURSIVE_WHIR;
      start++;
    }
    if (checking && argc > start + 1 && !strcmp(argv[start], "--claim") &&
        strncmp(argv[start + 1], "--", 2)) {
      in.claim = argv[start + 1];
      start += 2;
    }
    if (argc >= start + 2 && strncmp(argv[start], "--", 2) &&
        strncmp(argv[start + 1], "--", 2)) {
      in.output = argv[start + 1];
      in.count = argc - start - 2;
      in.names = argv + start + 2;
      return process(argv[start], checking ? VERIFY : PROVE, in);
    }
  }
  if (argc >= 3 && !strcmp(argv[1], "run")) {
    in.count = argc - 3;
    in.names = argv + 3;
    return process(argv[2], RUN, in);
  }
  if (!in.libraries) {
    int status;
    if (argc == 3 && !strcmp(argv[1], "fmt") && strcmp(argv[2], "--check"))
      return process(argv[2], FMT, in);
    if (argc == 4 && !strcmp(argv[1], "fmt") && !strcmp(argv[2], "--check"))
      return process(argv[3], FMT_CHECK, in);
    status = store_command(argc, argv);
    if (status >= 0) return finish((Verdict)status);
  }
  if (cfg->extra_cli) {
    int status = cfg->extra_cli(cfg, argc, argv);
    if (status >= 0) return finish((Verdict)status);
  }
  fprintf(stderr,
          "usage: langc --version\n"
          "       langc [--db PATH] mcp\n"
          "       langc [--prelude FILE] [--prelude FILE] check [--json] FILE\n"
          "       langc check --manifest FILE\n"
          "       langc [--prelude FILE] [--prelude FILE] run FILE NAME [NAME ...]\n"
          "       langc [--prelude LIB] [--prelude LIB] prove [--whir] FILE OUT NAME [NAME ...]\n"
          "       langc [--prelude LIB] [--prelude LIB] verify [--whir] [--claim JSON] FILE PROOF NAME [NAME ...]\n"
          "       langc fmt [--check] FILE\n"
          "       langc [--db PATH] add|update|affected FILE\n"
          "       langc [--db PATH] rename OLD NEW\n"
          "       langc [--db PATH] export DIR\n"
          "       langc [--db PATH] query affected FILE\n"
          "       langc [--db PATH] query FORM ARG\n");
  return FAULT;
}
