/* Default pure-core configuration and active config accessor. */
#include "core_config.h"

static const CoreConfig default_cfg = {
  "lang-core",
  "0.1.0",
  0x4c434f52u, /* "LCOR" */
  "core.db",
  "core-check-v1",
  "core-store-v1",
  "core-run-v1",
  "core-prove-v1",
  "core-prove-v2",
  "core-verify-v1",
  "core-verify-v2",
  "Core/LCF1",
  "Core/LCW1",
  "LCF1",
  "LCW1",
  NULL,
  NULL
};

static CoreConfig active_cfg;
static int active_set;

const CoreConfig *core_config(void) {
  return active_set ? &active_cfg : &default_cfg;
}

void core_set_config(const CoreConfig *cfg) {
  if (!cfg) {
    active_set = 0;
    return;
  }
  active_cfg = *cfg;
  if (!active_cfg.name) active_cfg.name = default_cfg.name;
  if (!active_cfg.version) active_cfg.version = default_cfg.version;
  if (!active_cfg.store_app_id) active_cfg.store_app_id = default_cfg.store_app_id;
  if (!active_cfg.default_db) active_cfg.default_db = default_cfg.default_db;
  if (!active_cfg.check_schema) active_cfg.check_schema = default_cfg.check_schema;
  if (!active_cfg.store_schema) active_cfg.store_schema = default_cfg.store_schema;
  if (!active_cfg.run_schema) active_cfg.run_schema = default_cfg.run_schema;
  if (!active_cfg.prove_schema_fri) active_cfg.prove_schema_fri = default_cfg.prove_schema_fri;
  if (!active_cfg.prove_schema_whir) active_cfg.prove_schema_whir = default_cfg.prove_schema_whir;
  if (!active_cfg.verify_schema_fri) active_cfg.verify_schema_fri = default_cfg.verify_schema_fri;
  if (!active_cfg.verify_schema_whir) active_cfg.verify_schema_whir = default_cfg.verify_schema_whir;
  if (!active_cfg.proof_domain_fri) active_cfg.proof_domain_fri = default_cfg.proof_domain_fri;
  if (!active_cfg.proof_domain_whir) active_cfg.proof_domain_whir = default_cfg.proof_domain_whir;
  if (!active_cfg.proof_magic_fri) active_cfg.proof_magic_fri = default_cfg.proof_magic_fri;
  if (!active_cfg.proof_magic_whir) active_cfg.proof_magic_whir = default_cfg.proof_magic_whir;
  active_set = 1;
}
