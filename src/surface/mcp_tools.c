/* Tool names, schemas and accepted fields are defined together. Calls
 * produce a bounded argv for the same dispatcher as the public CLI. */
#define _POSIX_C_SOURCE 200809L
#include "mcp_tools.h"
#include <errno.h>
#include <string.h>
#include <sys/stat.h>

enum {
  FILE_IN = 1, PRELUDES = 2, NAMES = 4, OUT = 8,
  WHIR = 16, PROOF = 32, CLAIM = 64, ARG = 128
};
typedef enum { CHECK, CHECK_JSON, FMT, RUN, QUERY, AFFECTED, PROVE, VERIFY } Action;
struct Tool {
  const char *name;
  Action action;
  unsigned required, optional;
  const char *description;
};

static const Tool tools[] = {
  {"check", CHECK, FILE_IN, PRELUDES, "Check a source file. Return ok or the CLI diagnostic."},
  {"check_json", CHECK_JSON, FILE_IN, PRELUDES,
   "Check with counts, circuit rows and fix hints. Locations include preludes."},
  {"fmt", FMT, FILE_IN, 0, "Return canonical formatted source text without writing it."},
  {"run", RUN, FILE_IN|NAMES, PRELUDES,
   "Evaluate concrete observations and return a canonical JSON trace."},
  {"name", QUERY, ARG, 0, "Find a current binding by name."},
  {"hash", QUERY, ARG, 0, "Read canonical content and names by full lowercase SHA3-256 hash."},
  {"refs", QUERY, ARG, 0, "Read direct dependencies of a live name or immutable hash."},
  {"callers", QUERY, ARG, 0, "Find direct callers of a live name."},
  {"type", QUERY, ARG, 0, "Read the declared signature and type hash of a name."},
  {"dependents", QUERY, ARG, 0, "List all transitive callers of a live name."},
  {"find-by-signature", QUERY, ARG, 0, "Look up a type expression or exact type hash."},
  {"history", QUERY, ARG, 0, "Read the revisions of a binding across renames."},
  {"affected", AFFECTED, FILE_IN, 0, "Preview a store update and its obligations read-only."},
  {"prove", PROVE, FILE_IN|OUT|NAMES, PRELUDES|WHIR,
   "Write a fresh execution proof (FRI by default, or WHIR with whir=true)."},
  {"verify", VERIFY, FILE_IN|PROOF|NAMES, PRELUDES|WHIR|CLAIM,
   "Verify an execution proof against exact public inputs and optional run claim."}
};

#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
#define TEXT "{\"type\":\"string\",\"minLength\":1}"
#define PATH "\"type\":\"string\",\"minLength\":1,\"maxLength\":4096"
static const struct {
  const char *key;
  unsigned flag;
  const char *schema;
} fields[] = {
  {"file", FILE_IN, "{" PATH ",\"description\":\"Relative path to source file\"}"},
  {"preludes", PRELUDES, "{\"type\":\"array\",\"maxItems\":2,\"items\":{" PATH "},"
     "\"description\":\"Library paths in source order\"}"},
  {"names", NAMES, "{\"type\":\"array\",\"minItems\":1,\"maxItems\":64,\"items\":" TEXT ","
     "\"description\":\"Ordered observation names, including any repeats\"}"},
  {"out", OUT, "{" PATH ",\"description\":\"Unused relative output path\"}"},
  {"whir", WHIR, "{\"type\":\"boolean\",\"default\":false,"
     "\"description\":\"Use recursive WHIR proof format. Omit for masked FRI.\"}"},
  {"proof", PROOF, "{" PATH ",\"description\":\"Relative path to proof bytes\"}"},
  {"claim", CLAIM, "{" PATH ",\"description\":\"Exact run JSON file including LF\"}"},
  {"arg", ARG, TEXT}
};

const Tool *mcp_tool(const char *name) {
  size_t i;
  for (i = 0; i < COUNT(tools); i++)
    if (!strcmp(name, tools[i].name)) return &tools[i];
  return NULL;
}

static void properties(unsigned mask, int required) {
  size_t i;
  int comma = 0;
  for (i = 0; i < COUNT(fields); i++) {
    if (!(fields[i].flag & mask)) continue;
    if (comma) putchar(',');
    quoted(fields[i].key);
    if (!required) printf(":%s", fields[i].schema);
    comma = 1;
  }
}

void mcp_list(void) {
  size_t i;
  fputs("\"tools\":[", stdout);
  for (i = 0; i < COUNT(tools); i++) {
    const Tool *t = &tools[i];
    int writes = t->action == PROVE;
    if (i) putchar(',');
    printf("{\"name\":\"%s\",\"description\":", t->name);
    quoted(t->description);
    printf(",\"annotations\":{\"readOnlyHint\":%s,\"destructiveHint\":false,"
           "\"openWorldHint\":false},\"inputSchema\":{\"type\":\"object\","
           "\"additionalProperties\":false,\"properties\":{", writes ? "false" : "true");
    properties(t->required | t->optional, 0);
    fputs("},\"required\":[", stdout);
    properties(t->required, 1);
    fputs("]}}", stdout);
  }
  putchar(']');
}

/* The operator supplies a trusted working directory. Reject special files,
 * symlinks and parent components, including in output paths. Missing files
 * go to the compiler for its regular, operation-specific IO diagnostics. */
static int path_ok(const char *s) {
  char part[4097];
  size_t i, start = 0;
  struct stat st;
  if (!s || !*s || !strncmp(s, "--", 2) || strlen(s) >= sizeof part) return 0;
  for (i = 0; ; i++) {
    if (!s[i] || s[i] == '/') {
      if (i == start || (i-start == 2 && s[start] == '.' && s[start+1] == '.')) return 0;
      part[i] = 0;
      if (lstat(part, &st) == 0) {
        if (s[i] ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) return 0;
      } else if (errno != ENOENT) return 0;
      if (!s[i]) return 1;
      start = i+1;
    }
    part[i] = s[i];
  }
}

static const char *validate(const Tool *tool, Json *args) {
  Json *v;
  unsigned supplied = 0;
  if (!args) return "Supply the required arguments.";
  for (v = args+1; v < args->next; v = v->next) {
    unsigned flag = 0;
    size_t i;
    for (i = 0; i < COUNT(fields); i++)
      if (!strcmp(fields[i].key, v->key)) flag = fields[i].flag;
    if (!(flag & (tool->required | tool->optional))) return "Unexpected argument for this tool.";
    supplied |= flag;
    if (flag == WHIR) {
      if (v->kind != J_FALSE && v->kind != J_TRUE) return "whir must be a boolean.";
    } else if (flag == NAMES || flag == PRELUDES) {
      Json *item;
      int count = 0;
      if (v->kind != J_ARRAY) return "names and preludes must be arrays.";
      for (item = v+1; item < v->next; item = item->next) {
        if (!string_of(item) || !*item->text) return "Expected a nonempty string in the array.";
        if (flag == PRELUDES && !path_ok(item->text)) return "Invalid relative prelude path.";
        count++;
      }
      if (flag == PRELUDES && count > 2) return "Supply at most two preludes in order.";
      if (flag == NAMES && (!count || count > 64))
        return "Supply 1 to 64 observation names.";
    } else {
      if (!string_of(v) || !*v->text) return "Supply a nonempty string.";
      if ((flag & (FILE_IN|OUT|CLAIM|PROOF)) && !path_ok(v->text))
        return "Use a relative regular file path without symlinks or parent components.";
    }
  }
  if ((supplied & tool->required) != tool->required) return "Missing required tool argument.";
  return NULL;
}

static void push(Invocation *run, char *arg) {
  run->argv[run->argc++] = arg;
}

static void option(Invocation *run, char *key, char *value) {
  if (value) {
    push(run, key);
    push(run, value);
  }
}

const char *mcp_arguments(const Tool *t, Json *args, char *database, Invocation *run) {
  const char *why = validate(t, args);
  Json *libs, *names, *item, *whir;
  if (why) return why;
  *run = (Invocation){0};
  run->plain = t->action == CHECK || t->action == FMT;
  push(run, "langc");
  libs = member(args, "preludes");
  if (libs)
    for (item = libs+1; item < libs->next; item = item->next)
      option(run, "--prelude", item->text);
  if (t->action == QUERY || t->action == AFFECTED)
    option(run, "--db", database);
  if (t->action == QUERY) {
    push(run, "query");
    push(run, (char *)t->name);
    push(run, string_of(member(args, "arg")));
  } else {
    push(run, t->action == CHECK_JSON ? "check" : (char *)t->name);
    if (t->action == CHECK_JSON) push(run, "--json");
    whir = member(args, "whir");
    if (whir && whir->kind == J_TRUE) push(run, "--whir");
    option(run, "--claim", string_of(member(args, "claim")));
    push(run, string_of(member(args, "file")));
    if (t->action == PROVE) push(run, string_of(member(args, "out")));
    if (t->action == VERIFY) push(run, string_of(member(args, "proof")));
    names = member(args, "names");
    if (names)
      for (item = names+1; item < names->next; item = item->next) push(run, item->text);
  }
  run->argv[run->argc] = NULL;
  return NULL;
}
