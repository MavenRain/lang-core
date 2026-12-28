#ifndef LANGCORE_CONFIG_H
#define LANGCORE_CONFIG_H

#include <stddef.h>
#include <stdint.h>

typedef struct CoreDomain CoreDomain;
typedef struct CoreConfig CoreConfig;

/* Per-language identity and extension points. Supply one CoreConfig from
 * main.c and pass it to core_cli_main(). Fields left NULL fall back to
 * the built-in lang-core defaults. */
struct CoreConfig {
  const char *name;              /* e.g. "demo" */
  const char *version;           /* e.g. "0.1.0" */
  uint32_t store_app_id;         /* SQLite PRAGMA application_id */
  const char *default_db;        /* e.g. "demo.db" */
  const char *check_schema;      /* e.g. "demo-check-v1" */
  const char *store_schema;      /* e.g. "demo-store-v1" */
  const char *run_schema;        /* e.g. "demo-run-v1" */
  const char *prove_schema_fri;  /* e.g. "demo-prove-v1" */
  const char *prove_schema_whir; /* e.g. "demo-prove-v2" */
  const char *verify_schema_fri; /* e.g. "demo-verify-v1" */
  const char *verify_schema_whir;/* e.g. "demo-verify-v2" */
  const char *proof_domain_fri;  /* domain separation label, e.g. "Demo/FRI1" */
  const char *proof_domain_whir; /* domain separation label, e.g. "Demo/WHR1" */
  const char *proof_magic_fri;   /* 4-byte file magic, e.g. "LCF1" */
  const char *proof_magic_whir;  /* 4-byte file magic, e.g. "LCW1" */
  const CoreDomain *domain;      /* NULL for pure cubical + F1 languages */
  /* Optional consumer hook for extra CLI verbs (return -1 if unhandled). */
  int (*extra_cli)(const CoreConfig *cfg, int argc, char **argv);
};

/* Active process configuration. Defaults to the reference lang-core config. */
const CoreConfig *core_config(void);
void core_set_config(const CoreConfig *cfg);

#endif
